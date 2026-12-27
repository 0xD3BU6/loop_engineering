# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-27

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 662 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 662 |
| Unique family labels | 13 |
| Unique file types | 10 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 60 |
| Mirai | 12 |
| Snowlight | 12 |
| Prometei | 5 |
| Meterpreter | 3 |
| Hajime | 1 |
| VShell | 1 |
| Amadey | 1 |
| njrat | 1 |
| CoinMiner | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 45 |
| exe | 18 |
| sh | 13 |
| apk | 10 |
| zip | 7 |
| macho | 2 |
| dll | 2 |
| js | 1 |
| ps1 | 1 |
| bat | 1 |

## Per-Sample Analysis

### Sample 1: `21e898a6a292b612`

| Field | Value |
|---|---|
| SHA-256 | `21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580` |
| Family label | `unknown` |
| File name | `21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580` |
| File type | `elf` |
| First seen | `2026-12-27 05:58:35` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bcf69c9c3a1a65c135449f63f54c07b3` |
| SHA-1 | `454e019539df58aa6d434e47188a7c6ca1a2d367` |
| SHA-256 | `21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580` |
| SHA3-384 | `99c4238b5d1436fa60a1b42732eb8afd5c22eecb63716d0a592db2a8a812d6b72a37b43397b89b8a93e07a8979180e5b` |
| TLSH | `T1A2D68C03ECA41AA9C09DD175C62296627B327C895B7073E36B63F7242F72BD07A79710` |
| TELFHASH | `t11562a9314abc71b5b2a6ca11f3a3b4f495331cb563f478b11023a995efd1e801cea827` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `196608:UjBdONsHfHW/yTDnDajSsYKuuhPv7fzMrx8:UYsHfHkyXnDobhPvDwF8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_21e898a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580"
    family = "unknown"
    file_name = "21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580"
    file_type = "elf"
    first_seen = "2026-12-27 05:58:35"
  condition:
    hash.sha256(0, filesize) == "21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580"
}
```

### Sample 2: `ba88a78be68a2ea8`

| Field | Value |
|---|---|
| SHA-256 | `ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3` |
| Family label | `Mirai` |
| File name | `ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3` |
| File type | `elf` |
| First seen | `2026-12-27 05:54:33` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3cd98823d6cd6ae9eb225cdf514e81fa` |
| SHA-1 | `22194b177a8ee4b421ec4025da6534c1c4d147ab` |
| SHA-256 | `ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3` |
| SHA3-384 | `51fe426190c5e28eb1bfb63ce30f7022c482ce16b67ffdfd73249220ab2b7d7597ef9f396bbbf8632f63f509a86a4240` |
| TLSH | `T1B744398AFD81AF25D5C5227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_002_ba88a78b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3"
    family = "Mirai"
    file_name = "ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3"
    file_type = "elf"
    first_seen = "2026-12-27 05:54:33"
  condition:
    hash.sha256(0, filesize) == "ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3"
}
```

### Sample 3: `2b6bbf41412c32dd`

| Field | Value |
|---|---|
| SHA-256 | `2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9` |
| Family label | `unknown` |
| File name | `2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9.apk` |
| File type | `apk` |
| First seen | `2026-12-27 05:37:46` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b165e48d71f8c567c0fdc30775a55a6` |
| SHA-1 | `dd28a14bf0aaa66d735c465e074de6ae22de684a` |
| SHA-256 | `2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9` |
| SHA3-384 | `d8af359c726cf33e74c4cebbe30fd310abe6e5606a662add3f5894c901ce92ee59a6d66b85436cd051e36797f13e9f79` |
| TLSH | `T1B2072257FBC4997AF4F3933508365621E94B9C328B53928B9944323C68F76E05F89ACC` |
| SSDEEP | `393216:BPuYKg9SmN2LwRnUmGzIjoGNKew4YeJ6vm+7hfbiZxqcBoY6p7vS:BPuYKUS0QofGzIjo8KlqJs2uY6pe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_2b6bbf41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9"
    family = "unknown"
    file_name = "2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9.apk"
    file_type = "apk"
    first_seen = "2026-12-27 05:37:46"
  condition:
    hash.sha256(0, filesize) == "2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9"
}
```

### Sample 4: `144c1de676b64f58`

| Field | Value |
|---|---|
| SHA-256 | `144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a` |
| Family label | `unknown` |
| File name | `144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a.apk` |
| File type | `apk` |
| First seen | `2026-12-27 05:37:03` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `074dd74f7c62e9dcee56b927a8c49d27` |
| SHA-1 | `f18e5ddcdd95ff0397de24dad6e9f223320b15f3` |
| SHA-256 | `144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a` |
| SHA3-384 | `96627a5fdaff3d58751622d4e49860b491ea678fb841e5806d987a646a9689f8d169bb6627c2c5718e9cca1c24f00608` |
| TLSH | `T1B7B61257FFC8697AC4F793354836A721690B9C268B5392C7A904363C68F36D05E89ECC` |
| SSDEEP | `196608:RjBQ6roDvWxTRzMWbZgPukhDc6vT/j/wCHrB5DrbAjj:RjrrSgZtbZgWkhDff/V7fkj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_144c1de6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a"
    family = "unknown"
    file_name = "144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a.apk"
    file_type = "apk"
    first_seen = "2026-12-27 05:37:03"
  condition:
    hash.sha256(0, filesize) == "144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a"
}
```

### Sample 5: `7826440e1640dd00`

| Field | Value |
|---|---|
| SHA-256 | `7826440e1640dd004f4da0743b37a1173e4ce0d6ef6b373997c2aade86990412` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 05:33:15` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de96d6050a3a14eb3742549fb7dbf2e6` |
| SHA-1 | `2ca08fc7ce350aae6d05b3fdd2903bcb31ec842a` |
| SHA-256 | `7826440e1640dd004f4da0743b37a1173e4ce0d6ef6b373997c2aade86990412` |
| SHA3-384 | `76685a2ec84acc5591262150300352143241cfa1bd5f7428cf250585f2a13055812088083e9d3dd1a9761b8d0a935985` |
| TLSH | `T11AE09BFDBC3C4825714DAA7CF24905D99D83453E5D622159A2F20D16A03D139623823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPzqKnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XbqKlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_7826440e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7826440e1640dd004f4da0743b37a1173e4ce0d6ef6b373997c2aade86990412"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 05:33:15"
  condition:
    hash.sha256(0, filesize) == "7826440e1640dd004f4da0743b37a1173e4ce0d6ef6b373997c2aade86990412"
}
```

### Sample 6: `ecde6201b11e8845`

| Field | Value |
|---|---|
| SHA-256 | `ecde6201b11e88456c3e8fc4fe0796b91174d0d0433102799b26da92ab375f9f` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 05:33:07` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b43e3e8be0d52d12133955e22a6ee979` |
| SHA-1 | `8b80438ca5319a0de389b5b85689f3a6bec72735` |
| SHA-256 | `ecde6201b11e88456c3e8fc4fe0796b91174d0d0433102799b26da92ab375f9f` |
| SHA3-384 | `b07dc9ea1e64532844a405342dcdaff6ea625766e7094024ba296f62aef6f5977ec9346267d242acedfe2ac7f459a73a` |
| TLSH | `T13EE09BFE7C3C8825714DA97CF14904D59E43453E5D612165A2F11D16A03D139633833D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oP0d7znCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XsplJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_ecde6201
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ecde6201b11e88456c3e8fc4fe0796b91174d0d0433102799b26da92ab375f9f"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 05:33:07"
  condition:
    hash.sha256(0, filesize) == "ecde6201b11e88456c3e8fc4fe0796b91174d0d0433102799b26da92ab375f9f"
}
```

### Sample 7: `0a70f7d0923b7fd1`

| Field | Value |
|---|---|
| SHA-256 | `0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6` |
| Family label | `Hajime` |
| File name | `0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6` |
| File type | `elf` |
| First seen | `2026-12-27 05:27:48` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `265c51f1ee5cbe6d74170dec2531f5a9` |
| SHA-1 | `d9714f0dec1304cc9d07086dc006a2057f0d8448` |
| SHA-256 | `0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6` |
| SHA3-384 | `77c08765fb016af3a7f5e0718aa7d23751f61743ec7ac4f5759780786cd142eaaaab5e0afb2a1ab9f316119403ffb9c2` |
| TLSH | `T1CCF020F85BD4AE57D9F821BDD46E43712702C755D55BF757D014402C0C034A4AF5E6D0` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqkq1ZqDQKIqGgZsIvhP:BLey5AxQPiemc/Tqkq1sQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_007_0a70f7d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6"
    family = "Hajime"
    file_name = "0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6"
    file_type = "elf"
    first_seen = "2026-12-27 05:27:48"
  condition:
    hash.sha256(0, filesize) == "0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6"
}
```

### Sample 8: `64f920ce89a499ae`

| Field | Value |
|---|---|
| SHA-256 | `64f920ce89a499ae42bf23b605568036cc8b1ea66f3f4b5d73b1e0b824aad813` |
| Family label | `unknown` |
| File name | `macho_64f920ce89a4.bin` |
| File type | `macho` |
| First seen | `2026-12-27 05:26:30` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cfd54e84786200bd89e47f50ac5a3e43` |
| SHA-1 | `d49ebdfd7c36e4f2e24ff4d2da0e02b238899b08` |
| SHA-256 | `64f920ce89a499ae42bf23b605568036cc8b1ea66f3f4b5d73b1e0b824aad813` |
| SHA3-384 | `2eea18ae319e509ef6ec78cad38722a3312ec8b165eed89f0fb79a3529240a3f126a02749597e0ec7618b48a7e8089b6` |
| TLSH | `T1FB262340DF3516A6E8954039AD1D3FDC28A06BD46D08FADA63318F273E31B43F6671A6` |
| SSDEEP | `49152:yI7KrAWjRnFi5Q5VdIg5cAYUc8Kf2hwamefha7iuWi5yYCmXl7UzrEijPnRQ5ERN:ZR8s2Wrefha7iayYthUx1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_64f920ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64f920ce89a499ae42bf23b605568036cc8b1ea66f3f4b5d73b1e0b824aad813"
    family = "unknown"
    file_name = "macho_64f920ce89a4.bin"
    file_type = "macho"
    first_seen = "2026-12-27 05:26:30"
  condition:
    hash.sha256(0, filesize) == "64f920ce89a499ae42bf23b605568036cc8b1ea66f3f4b5d73b1e0b824aad813"
}
```

### Sample 9: `1d20df2c4377c558`

| Field | Value |
|---|---|
| SHA-256 | `1d20df2c4377c558c7f77e8eb326b924e57c0e71db5219ec1f0acb78725f6a0e` |
| Family label | `unknown` |
| File name | `lab-window.js` |
| File type | `js` |
| First seen | `2026-12-27 05:17:30` |
| Reporter | `Cerberus_SOC` |
| Tags | `Electron, js, MicrosoftStore, NexBoard, VantaRat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9cb2f72d395d58e5dfd27c3d0f1ec49` |
| SHA-1 | `e41b44bfa5cbf8f1fd61a71b52adc052268d2c3a` |
| SHA-256 | `1d20df2c4377c558c7f77e8eb326b924e57c0e71db5219ec1f0acb78725f6a0e` |
| SHA3-384 | `a3c2db7275556b6d00e1767914d1ce7793bd35ce4bed12a4bab6e0044f980cac9ea24e0bd6bc39b956d4912813b607cb` |
| TLSH | `T11C62FAE729AA227407627064171FF266F723C112B54AEEF0B99C02107FA063991FF6DD` |
| SSDEEP | `192:CM0H9QXPE3XjPk4j1sPUxOJyHffQJYj+IywCRQc/By/GC7WZ9+eIDk3WcBosmp6X:TY9QXs3TPkoWUxTAJzIEVqGp31Boeh9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_1d20df2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d20df2c4377c558c7f77e8eb326b924e57c0e71db5219ec1f0acb78725f6a0e"
    family = "unknown"
    file_name = "lab-window.js"
    file_type = "js"
    first_seen = "2026-12-27 05:17:30"
  condition:
    hash.sha256(0, filesize) == "1d20df2c4377c558c7f77e8eb326b924e57c0e71db5219ec1f0acb78725f6a0e"
}
```

### Sample 10: `4247afc44ff1c702`

| Field | Value |
|---|---|
| SHA-256 | `4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350` |
| Family label | `unknown` |
| File name | `4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350.apk` |
| File type | `apk` |
| First seen | `2026-12-27 05:15:51` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63b9bce28478f62c260bd5e632fed288` |
| SHA-1 | `0589ada6f4fb6da5e06294f163e5b9de45c07c5d` |
| SHA-256 | `4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350` |
| SHA3-384 | `89e4377ad215c3e71c0853f767c12da271d7bc0b0da0837a6af333a5bf682e72403d772ca152adec8fbf30ab8b81ec40` |
| TLSH | `T16B173341C07AE836D9D1F67DA0CD7825D4ABC48E870B86D13CAD42779F9EB26610723E` |
| SSDEEP | `393216:rSZg7j9Ml+/yYo+oi49nndOSIqq7tb+BZIT+FvbU4YZWPofAGfqka7e4PotWUFE6:Ws9k+6jmSdJIq4tqPLFvbCZWgfE7totX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_4247afc4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350"
    family = "unknown"
    file_name = "4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350.apk"
    file_type = "apk"
    first_seen = "2026-12-27 05:15:51"
  condition:
    hash.sha256(0, filesize) == "4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350"
}
```

### Sample 11: `364b60278448d28a`

| Field | Value |
|---|---|
| SHA-256 | `364b60278448d28a04656d0ab0e5fdd5afbdabd9f014c958df5a4a09bbad6ee6` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 05:12:42` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4a3acec4a4e9073803198b15ca960a5` |
| SHA-1 | `88cb9c0008156b2afe1e7918769609390eba19ed` |
| SHA-256 | `364b60278448d28a04656d0ab0e5fdd5afbdabd9f014c958df5a4a09bbad6ee6` |
| SHA3-384 | `16c803f58061f339c777cc8a7d0b0e9173aa67c2560abad762078e9960a33afa5bee3618399a1db29c661f7dd17247a2` |
| TLSH | `T1FEE09BF97C388925714DA97DF14E05D59D43453E5D612169A2F11D16A03D139623823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPw17znCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XY1PlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_364b6027
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "364b60278448d28a04656d0ab0e5fdd5afbdabd9f014c958df5a4a09bbad6ee6"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 05:12:42"
  condition:
    hash.sha256(0, filesize) == "364b60278448d28a04656d0ab0e5fdd5afbdabd9f014c958df5a4a09bbad6ee6"
}
```

### Sample 12: `e01089052e1ef9a3`

| Field | Value |
|---|---|
| SHA-256 | `e01089052e1ef9a3840e9407b108c12b16319f68f357e48a82685f65fd0c9189` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-27 05:00:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42849853633406705c88a0ef2d073390` |
| SHA-1 | `9ddf93552c0cc49a56af39278b1de5dcc7406177` |
| SHA-256 | `e01089052e1ef9a3840e9407b108c12b16319f68f357e48a82685f65fd0c9189` |
| SHA3-384 | `af078236b69aa94e2f2be5689b260c5296aa9783b3b902cc18b46b94b7dba1b256011f1bbe839c5a0880514104cc4a90` |
| TLSH | `T184556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSm:SDjxB4m5n8XlaPWi+d+a4TjxQP4Y` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_012_e0108905
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e01089052e1ef9a3840e9407b108c12b16319f68f357e48a82685f65fd0c9189"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 05:00:05"
  condition:
    hash.sha256(0, filesize) == "e01089052e1ef9a3840e9407b108c12b16319f68f357e48a82685f65fd0c9189"
}
```

### Sample 13: `7b3bb6b4adc9c89a`

| Field | Value |
|---|---|
| SHA-256 | `7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac` |
| Family label | `unknown` |
| File name | `7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac.apk` |
| File type | `apk` |
| First seen | `2026-12-27 04:54:30` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0ae02c65087871f2b3b28589d8b6f1f` |
| SHA-1 | `107bf380de185b0f9436d38d8c0654161b67c413` |
| SHA-256 | `7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac` |
| SHA3-384 | `0c174657dc550d9c818eab50fb0b4b3e85040ae3cb412861c44f7f14ea2a24cdd8951680e52f660bd3fbda58d17eee05` |
| TLSH | `T15CC63377C78AD9B7F40315308C522272AA8C4AF2D5501B7F2DEF405AF2E6A6BD741A4C` |
| SSDEEP | `196608:yGrxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMP:rVPyT0kdZ41wgI2hY0o6d1RCo91VZVRs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_7b3bb6b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac"
    family = "unknown"
    file_name = "7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac.apk"
    file_type = "apk"
    first_seen = "2026-12-27 04:54:30"
  condition:
    hash.sha256(0, filesize) == "7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac"
}
```

### Sample 14: `42b34823ad5d3a72`

| Field | Value |
|---|---|
| SHA-256 | `42b34823ad5d3a725f76de61a512a966e5da1cbca6aef904674889bcb9718f08` |
| Family label | `unknown` |
| File name | `mal.ps1` |
| File type | `ps1` |
| First seen | `2026-12-27 04:53:18` |
| Reporter | `Kejult` |
| Tags | `downloader, ps1, Stealer, trojan` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9ed96b24284f4a02f98f4e58060d876e` |
| SHA-1 | `de7b274bb9fc723b5e92e75f0c6ffd99f745cbda` |
| SHA-256 | `42b34823ad5d3a725f76de61a512a966e5da1cbca6aef904674889bcb9718f08` |
| SHA3-384 | `befc699d55afdf9c81f9553125d1fcfe145df6c74c690c9e8f16ec252bd4366da7c84596e5edf424ae3ff21a9772a721` |
| TLSH | `T1E7A0222F0E008083020202032B2BC22FEE22B00A0A803AC0F0E30838B082CFA20C0020` |
| SSDEEP | `3:PORRYiTXLRIfHFLFIMLRn0vPNeH:mRXLeIkRCNo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_42b34823
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42b34823ad5d3a725f76de61a512a966e5da1cbca6aef904674889bcb9718f08"
    family = "unknown"
    file_name = "mal.ps1"
    file_type = "ps1"
    first_seen = "2026-12-27 04:53:18"
  condition:
    hash.sha256(0, filesize) == "42b34823ad5d3a725f76de61a512a966e5da1cbca6aef904674889bcb9718f08"
}
```

### Sample 15: `35022d00dec6c890`

| Field | Value |
|---|---|
| SHA-256 | `35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e` |
| Family label | `Mirai` |
| File name | `powerpc` |
| File type | `elf` |
| First seen | `2026-12-27 04:41:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7ac593401fca34397ad922121c772d3a` |
| SHA-1 | `a0820985e95304838a7791930fd42b50cf24bb69` |
| SHA-256 | `35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e` |
| SHA3-384 | `8dfa42a568d9bfef96c821792c1463c4339c0e8aeee1864278ba4a882615fc3d8cc85ee9882405185eb6a0e2ce177749` |
| TLSH | `T10C444B03770D0F03D2532EF0273F5BD083DFAD9228F4A684695ABD9592769B23149ADE` |
| SSDEEP | `6144://iM5Xkr0WYLOdFQi+xLyUczs9kL1K5U5y5RLDnX/33g5i5M5yL:/J/evL+KkE0iyL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_35022d00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e"
    family = "Mirai"
    file_name = "powerpc"
    file_type = "elf"
    first_seen = "2026-12-27 04:41:04"
  condition:
    hash.sha256(0, filesize) == "35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e"
}
```

### Sample 16: `aff2837f4fd05c9f`

| Field | Value |
|---|---|
| SHA-256 | `aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a` |
| Family label | `VShell` |
| File name | `01db3192ef7534ab3bd7bac37660cc6d.exe` |
| File type | `exe` |
| First seen | `2026-12-27 04:40:34` |
| Reporter | `abuse_ch` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01db3192ef7534ab3bd7bac37660cc6d` |
| SHA-1 | `b9d863736718b714b51925eb517b38cdea66d654` |
| SHA-256 | `aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a` |
| SHA3-384 | `04f062bef4e119da23d902c9f51e59677e7a7d3cabea4d2398eb4bca39ee719ca1f46e137edabf13f159cf7ceeafd3b3` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T13A715088F3135AF1E42C87F940D3A514C459ABB8C250AF4D5E60281D3C220BA265AF96` |
| SSDEEP | `48:6Icwm0rt2WpJ8zrD7TLjpSpc1ZsSYr8XxhxhwcRaK:4jWtbSNSYp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_016_aff2837f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a"
    family = "VShell"
    file_name = "01db3192ef7534ab3bd7bac37660cc6d.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:34"
  condition:
    hash.sha256(0, filesize) == "aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a"
}
```

### Sample 17: `517144b0ddb308d7`

| Field | Value |
|---|---|
| SHA-256 | `517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357` |
| Family label | `Amadey` |
| File name | `C4595BCEE10E4EB0F7FFB0C94BE2407A.exe` |
| File type | `exe` |
| First seen | `2026-12-27 04:40:28` |
| Reporter | `abuse_ch` |
| Tags | `Amadey, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4595bcee10e4eb0f7ffb0c94be2407a` |
| SHA-1 | `12ca6e3a3c10bfb5954b8f02356970df05c88d32` |
| SHA-256 | `517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357` |
| SHA3-384 | `d989880de156a96564568a027e64bd9e10d0838362400c61812d6707e27c913cd6c44cee180ac4491a35c8d50f055afb` |
| IMPHASH | `5cb06090be3ece7019af6249f49b8b9c` |
| TLSH | `T1A0945B203857D032D56091B11FBAFFE695AD68258B7109EB77C44E379A201D3AA31F3E` |
| SSDEEP | `12288:L0x4teubfiu1l/mnSBe31HnqHOW8oAyx7E:dhmW6nqmoHt` |

#### Technical Assessment

- The sample is tracked as `Amadey` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Amadey_017_517144b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357"
    family = "Amadey"
    file_name = "C4595BCEE10E4EB0F7FFB0C94BE2407A.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:28"
  condition:
    hash.sha256(0, filesize) == "517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357"
}
```

### Sample 18: `e0d08b2232e062c4`

| Field | Value |
|---|---|
| SHA-256 | `e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec` |
| Family label | `Meterpreter` |
| File name | `p.exe` |
| File type | `exe` |
| First seen | `2026-12-27 04:40:23` |
| Reporter | `abuse_ch` |
| Tags | `exe, Meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9db0f9631b3691a53900719d10359564` |
| SHA-1 | `e7e691f6c201091ccfa5fa0d1e009c05ad35b7fc` |
| SHA-256 | `e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec` |
| SHA3-384 | `025622f0dae8a0322dfadccc46d79b5f7570938441c8f86252b0c69bae6f2c7400e362fe817bb04ee4e0c2910aa3b43c` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T127F1728763166CB6F6380EFFC283CEA592FD7B246667071B021C002A618091A7932A83` |
| SSDEEP | `24:ev1GSkiiljEaetMpFNknehtht6dp5J7PFW3KLqWaIRsICUWap:qkfjDnanehthEdxRW32aITI` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_018_e0d08b22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec"
    family = "Meterpreter"
    file_name = "p.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:23"
  condition:
    hash.sha256(0, filesize) == "e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec"
}
```

### Sample 19: `f10bdf25639de7d3`

| Field | Value |
|---|---|
| SHA-256 | `f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485` |
| Family label | `Meterpreter` |
| File name | `winx86mt4444.exe` |
| File type | `exe` |
| First seen | `2026-12-27 04:40:19` |
| Reporter | `abuse_ch` |
| Tags | `exe, Meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b52388aefb20ca50c94bc372256c6961` |
| SHA-1 | `f66c405b08be84394b4ed64910f15499631d7895` |
| SHA-256 | `f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485` |
| SHA3-384 | `d556e29fc6f6f9145fd36f25062cd686fc094b21cf7b6daec14c1c5b71e0f19fa01c139c14850fb9b5f54540d0124296` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T148E1D0A363364CB7F3391BBE8283969561FDBB3002A20B490A5808551082D1539B9F92` |
| SSDEEP | `24:ev1GSkiiljEowS3eUI430Myt8XZh9h9ClfASlqJMKup+:qkfj20ex4ty6XZh9hMlvqMKb` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_019_f10bdf25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485"
    family = "Meterpreter"
    file_name = "winx86mt4444.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:19"
  condition:
    hash.sha256(0, filesize) == "f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485"
}
```

### Sample 20: `7d87f98646f963b6`

| Field | Value |
|---|---|
| SHA-256 | `7d87f98646f963b6e03a9254ce384f93dda911175bd933d99144ee4bbe186717` |
| Family label | `Meterpreter` |
| File name | `winx64mt4444.exe` |
| File type | `exe` |
| First seen | `2026-12-27 04:40:14` |
| Reporter | `abuse_ch` |
| Tags | `exe, Meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2fe9a2907b6970cd2c8ae6314c0688b3` |
| SHA-1 | `6a2363b9ccef72b1c8b679d24244b1b09e2b9221` |
| SHA-256 | `7d87f98646f963b6e03a9254ce384f93dda911175bd933d99144ee4bbe186717` |
| SHA3-384 | `bf5a7bda225ae729e2f28e48dcd667851c153119ea2754b818b072e42654da1f562b1a3ca53dfbdad303b9fba1273c05` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T17FF1428273166CA6FA3907BF8283DB9696FDBB3422B7071A1628102E714091A7535A42` |
| SSDEEP | `24:ev1GSkiiljEFtMpFNknehtht6dp5JXUc/FW3KZq/IIliTRwvGwI7Kp:qkfj82anehthEdxEyW3pIIORB` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_020_7d87f986
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d87f98646f963b6e03a9254ce384f93dda911175bd933d99144ee4bbe186717"
    family = "Meterpreter"
    file_name = "winx64mt4444.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:14"
  condition:
    hash.sha256(0, filesize) == "7d87f98646f963b6e03a9254ce384f93dda911175bd933d99144ee4bbe186717"
}
```

### Sample 21: `e036bd674f7d5864`

| Field | Value |
|---|---|
| SHA-256 | `e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef` |
| Family label | `njrat` |
| File name | `D9B7FC653E0223EEA93C5DFEEAC123C0.exe` |
| File type | `exe` |
| First seen | `2026-12-27 04:40:08` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9b7fc653e0223eea93c5dfeeac123c0` |
| SHA-1 | `2b766c78efecb9899b8b423a3d43df59644db3a0` |
| SHA-256 | `e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef` |
| SHA3-384 | `cbbb96308da76ecdaee96d9e132505e6766bdefc4dc4b662081318852ec3bb51fcad3b976fae2a15bc581bc80b4a27c2` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T11162F60663E9433BEAAD0E796C735700077AEB008853CB6E6CD4552F0DA77904BA2B67` |
| SSDEEP | `384:U2M98U6m3XHY0a7oQC/vqMYRbmNECzWTsPi6pWdPW:s+m3XHY0moBkbbvTsPg` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_021_e036bd67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef"
    family = "njrat"
    file_name = "D9B7FC653E0223EEA93C5DFEEAC123C0.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:08"
  condition:
    hash.sha256(0, filesize) == "e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef"
}
```

### Sample 22: `7aa3e6e88b8910b3`

| Field | Value |
|---|---|
| SHA-256 | `7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-27 04:27:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d5bff24337f945dc5d490035a996e94` |
| SHA-1 | `bfe011d4867f6a19fcc920dc810d2c7bf32a1118` |
| SHA-256 | `7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f` |
| SHA3-384 | `4ef604d974d0cf719a37fb5c9eb9774e1e88d47570b8b2fb3de33115a0f9224622e822877b17672eb353afc314645d28` |
| TLSH | `T1D2D58D4BF5A244ACD9BDC834834FE073E624B8954117762B7FD09B112B7AE609F0DB92` |
| SSDEEP | `49152:XrgtFZO2mjuRoTPvcIOS9XuvEAzhZNZwIU6iy6DRTD:BXcS3F9FANZP+f` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_7aa3e6e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 04:27:05"
  condition:
    hash.sha256(0, filesize) == "7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f"
}
```

### Sample 23: `a5c04bf43a69342c`

| Field | Value |
|---|---|
| SHA-256 | `a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb` |
| Family label | `unknown` |
| File name | `a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb.apk` |
| File type | `apk` |
| First seen | `2026-12-27 04:22:42` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `05b3c9c3d915b27c8fdd670186b0ea29` |
| SHA-1 | `d973b27f9ca942726c3464f834fa3969298d9fcc` |
| SHA-256 | `a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb` |
| SHA3-384 | `72277e3b25e4ede930f2599ade9d497c2782182b0947be52325dc433f9655cb426171d652ea41f1d136fd13c81b3eff5` |
| TLSH | `T1FA173355477B2F04DB9641BD886E5893B7A2A0373713871B384D48F2AF500FC9EEA7A4` |
| SSDEEP | `393216:addfbDEBF6YxGEpf9AIkppU7BsYtquNZU98lSeGIkEj:adZDEB0YxJfG/ppU7C9uNZU98Tp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_a5c04bf4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb"
    family = "unknown"
    file_name = "a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb.apk"
    file_type = "apk"
    first_seen = "2026-12-27 04:22:42"
  condition:
    hash.sha256(0, filesize) == "a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb"
}
```

### Sample 24: `f70ed10756c42403`

| Field | Value |
|---|---|
| SHA-256 | `f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124` |
| Family label | `Mirai` |
| File name | `f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124` |
| File type | `elf` |
| First seen | `2026-12-27 04:22:08` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7c4bd9b40e6f3520d6d2353547611dd` |
| SHA-1 | `c7a31dba22f1a50968550ab2aa6ea6737027da3d` |
| SHA-256 | `f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124` |
| SHA3-384 | `5897e5549703c0d4ddaf25a0d7db9741335aca132d376d687c7f2e4bd35428ded7932d8e7706e2f9a835330db558ce95` |
| TLSH | `T173F3199EFD81EE6546C127BBFE2E418A330317B4D2EB71129D141F2876CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwS:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_024_f70ed107
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124"
    family = "Mirai"
    file_name = "f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124"
    file_type = "elf"
    first_seen = "2026-12-27 04:22:08"
  condition:
    hash.sha256(0, filesize) == "f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124"
}
```

### Sample 25: `dce5f3c415bc3b2b`

| Field | Value |
|---|---|
| SHA-256 | `dce5f3c415bc3b2b90f2e31498c495e6b1d4312b6eb3c2c583202628d2cd7bcd` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 04:21:58` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1c0ac34d8bd1d5dd19eea27672f064e2` |
| SHA-1 | `dbcf4e2cf0b1e92c0fc0584702cf64170828b199` |
| SHA-256 | `dce5f3c415bc3b2b90f2e31498c495e6b1d4312b6eb3c2c583202628d2cd7bcd` |
| SHA3-384 | `6121174e6f3df8bc65816156cb886b3cb3564d3c1c6f236fde5224790a1c6841bd10670a741648370639dc0309fb9483` |
| TLSH | `T152E09BFA6C3C4825714DA97CF14D05D59D43453E5D62215592F20D16603D539623823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPSfnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XKflJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_dce5f3c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dce5f3c415bc3b2b90f2e31498c495e6b1d4312b6eb3c2c583202628d2cd7bcd"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 04:21:58"
  condition:
    hash.sha256(0, filesize) == "dce5f3c415bc3b2b90f2e31498c495e6b1d4312b6eb3c2c583202628d2cd7bcd"
}
```

### Sample 26: `07918cf7691672b0`

| Field | Value |
|---|---|
| SHA-256 | `07918cf7691672b0afbef46f8c27bdfaa0b75ecb95157a976297ff070e3c5811` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 04:21:49` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9894e7cf0849e83d8cc0892f620d638b` |
| SHA-1 | `5ca563e7302131b67e547286ebfc7b322ce11a48` |
| SHA-256 | `07918cf7691672b0afbef46f8c27bdfaa0b75ecb95157a976297ff070e3c5811` |
| SHA3-384 | `d6b43a5b85c44ec4514cc77c5a21bc88b063e0dc1abf4203b9ea45255ea39177e244e9e0b7163a127845d04f80b8d269` |
| TLSH | `T1B4E09BFDAC384825714DA97CF24D05DA9D43453E5D61315596F20D16603D139673C23D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPyjnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XajlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_07918cf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07918cf7691672b0afbef46f8c27bdfaa0b75ecb95157a976297ff070e3c5811"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 04:21:49"
  condition:
    hash.sha256(0, filesize) == "07918cf7691672b0afbef46f8c27bdfaa0b75ecb95157a976297ff070e3c5811"
}
```

### Sample 27: `6269b4044c679dd2`

| Field | Value |
|---|---|
| SHA-256 | `6269b4044c679dd265ee19d6d166a0e6b9680dbbc0f634340742fbe017133cf8` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 04:21:42` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2afe11e3bf29cd767aeba666c71c1735` |
| SHA-1 | `dae1e25dd783b5dbdbb20e2e79ac583b9f02feeb` |
| SHA-256 | `6269b4044c679dd265ee19d6d166a0e6b9680dbbc0f634340742fbe017133cf8` |
| SHA3-384 | `60c0cddd62c2832f0e6b32286954485b8764951c008934bf3bc6e134bf3025384b637385ec6df4ac24718702b8591e77` |
| TLSH | `T180E02BFDBC3C8825314EAA3CF14905C68D83443E4D21211592F10D16603D238223833C` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPcnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XElJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_6269b404
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6269b4044c679dd265ee19d6d166a0e6b9680dbbc0f634340742fbe017133cf8"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 04:21:42"
  condition:
    hash.sha256(0, filesize) == "6269b4044c679dd265ee19d6d166a0e6b9680dbbc0f634340742fbe017133cf8"
}
```

### Sample 28: `82a0e31b07c1c29f`

| Field | Value |
|---|---|
| SHA-256 | `82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc` |
| Family label | `Mirai` |
| File name | `82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc.elf` |
| File type | `elf` |
| First seen | `2026-12-27 04:18:36` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89dd35deba42c713a43ba706be8524f4` |
| SHA-1 | `070b68351a0151cea9196e78c7dd1214e9c83298` |
| SHA-256 | `82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc` |
| SHA3-384 | `d81450a68b0e48603ec6984d28e15c78c9440e84f4e7b0b04ddc6e54b390a317157b6844c7a78373aba76d610a783bb8` |
| TLSH | `T18004A50AAF610FFBD8AFDD3746A9060639CC650722A53B363674D628F54B90B49D3C78` |
| SSDEEP | `1536:KvIKOIAslvb21y4hx5PoY+FtqYcBuwoN+mHvWuShI0/d3hHu6W0YGbPc+FJ/Oal6:TBhWb2OYmtH6uwpOWDTFJ/ap/EaX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_82a0e31b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc"
    family = "Mirai"
    file_name = "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc.elf"
    file_type = "elf"
    first_seen = "2026-12-27 04:18:36"
  condition:
    hash.sha256(0, filesize) == "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc"
}
```

### Sample 29: `0a7517602185d398`

| Field | Value |
|---|---|
| SHA-256 | `0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f` |
| Family label | `Mirai` |
| File name | `0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f.elf` |
| File type | `elf` |
| First seen | `2026-12-27 04:17:04` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ac1a348d3a2efa7eba77236e77da3de` |
| SHA-1 | `1cfd83cb30c100cee611e759fc8cb13d7f8abc39` |
| SHA-256 | `0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f` |
| SHA3-384 | `2cec1eace0b33bb575b66ac952f50076c9febd113c97d89a74419f669cc8e9126db714c789923f2542b29e90b4278aae` |
| TLSH | `T1A5E30946F9819B16D5D111BAFE1E128E37231B38E3DE72029D246F707B8A87B0E3B515` |
| TELFHASH | `t1e3e02226ab140ce87b8d8f1990fd379c0dd4b1ea3e1c7c0696999b4f00032e2b01ec2e` |
| SSDEEP | `3072:0McW4UMOScLtptjCca1cSkvMc5zESZX0xi:WW4nuLtXjTamS+2SZExi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_0a751760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f"
    family = "Mirai"
    file_name = "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f.elf"
    file_type = "elf"
    first_seen = "2026-12-27 04:17:04"
  condition:
    hash.sha256(0, filesize) == "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f"
}
```

### Sample 30: `e780bef80fd31e83`

| Field | Value |
|---|---|
| SHA-256 | `e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c` |
| Family label | `Mirai` |
| File name | `e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c.elf` |
| File type | `elf` |
| First seen | `2026-12-27 04:16:55` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3318eb93bd11ffa085fabb0ae0c493f1` |
| SHA-1 | `deb07df5773b7671af29b96134dea87fe43e98b9` |
| SHA-256 | `e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c` |
| SHA3-384 | `fdce92e27ed983d5a2fddadacc4dff3c4f0e498f0e4a8940b5aedadc738a73f4787adfef4910c8ed5184aadc2101123f` |
| TLSH | `T150D31A45FD518F13C6C112BBFB5E428D3B2A5768E2EF720399255F21378A86B0E3B542` |
| TELFHASH | `t132f08b164a7088edf7d22225e0ea621fdeeb72743d61086066f92c8e0342dd2381752e` |
| SSDEEP | `1536:jqubIBWnq9bqkkNmybyoy8H6wPaAHTPJDwfDjzTT7rkK2ng15SRYme1hlK6wywDz:jqH9b6PPaCP5wfzzrkKP1ERYJwrO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_e780bef8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c"
    family = "Mirai"
    file_name = "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c.elf"
    file_type = "elf"
    first_seen = "2026-12-27 04:16:55"
  condition:
    hash.sha256(0, filesize) == "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c"
}
```

### Sample 31: `a8f06f54c1550c02`

| Field | Value |
|---|---|
| SHA-256 | `a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37` |
| Family label | `unknown` |
| File name | `a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37` |
| File type | `elf` |
| First seen | `2026-12-27 04:13:25` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Kinsing` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `edf298bc887449f313ba92fa0c11e640` |
| SHA-1 | `f9789d258d546e10626ae73e9424bf92d1e286e2` |
| SHA-256 | `a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37` |
| SHA3-384 | `acdca5d23dbf8dd59286e267f7b97ca30c2faf6d3e5aa1f10d427132203be8f4a6281354d174f719b4b1c3a792e6fef1` |
| TLSH | `T11F7617527F99DE0FD39431368EA7C23473D27D0085A060379A66F7081EBE2A4D95BED8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:1VnMLXU/dEwTd7WMbh+D6L0Yc7cYbpRG91yOHHEt5E1:R3Tcx3vO1fnEjE1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_a8f06f54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37"
    family = "unknown"
    file_name = "a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37"
    file_type = "elf"
    first_seen = "2026-12-27 04:13:25"
  condition:
    hash.sha256(0, filesize) == "a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37"
}
```

### Sample 32: `58497e69b28be36a`

| Field | Value |
|---|---|
| SHA-256 | `58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23` |
| Family label | `unknown` |
| File name | `58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23` |
| File type | `elf` |
| First seen | `2026-12-27 04:04:12` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Kinsing` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9636ee9df3f7cd20e7652448f31509de` |
| SHA-1 | `ce63fb2e82e3533b56ed8e289c92f6bb60957f36` |
| SHA-256 | `58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23` |
| SHA3-384 | `e9657ec7b8faf13075999cc7b84ee4009e31b4e3b80cf2791fad2c61273ef3cdb1d24ac8837e8cc9da0964a69df189d8` |
| TLSH | `T1DF7617136B58EB0EC62821341DB1DAE4677A1C8A42DB9517B381F31DE9F20BC596ECF1` |
| TELFHASH | `t1caa0022304a9558d65681ab45d2cf718aef1dc13e1381c1cbe142dc7041c456225c46a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:NogEBEgrSQyiPFaufcSNO3Pne5LlnEjEQ:NoSgrSQyiPFaufcSNO3Pne5ZnfQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_58497e69
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23"
    family = "unknown"
    file_name = "58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23"
    file_type = "elf"
    first_seen = "2026-12-27 04:04:12"
  condition:
    hash.sha256(0, filesize) == "58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23"
}
```

### Sample 33: `c5c93837edd504ab`

| Field | Value |
|---|---|
| SHA-256 | `c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4` |
| Family label | `unknown` |
| File name | `c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4` |
| File type | `elf` |
| First seen | `2026-12-27 03:59:02` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Kinsing` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bde2209e38bffcc196fdfef2cd639195` |
| SHA-1 | `931b9b837cc947f097ebe581513f17e04c328904` |
| SHA-256 | `c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4` |
| SHA3-384 | `cc111423c8a865166f4b8cbdeb32e187098f36cfe154f380805d896e4e69acbaed554b0018875aff99c71b19123f55f6` |
| TLSH | `T1597608C1E9A1D24AD23D6D31EFE5EFDCD2662E315CC95A4AC9D8F33E1CB218480B55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:77grUAOWZ/OWVHq6k3xvIIu7GjJtnDjE6:/6o3x2GjTn86` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_c5c93837
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4"
    family = "unknown"
    file_name = "c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4"
    file_type = "elf"
    first_seen = "2026-12-27 03:59:02"
  condition:
    hash.sha256(0, filesize) == "c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4"
}
```

### Sample 34: `93c071da49e7746f`

| Field | Value |
|---|---|
| SHA-256 | `93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05` |
| Family label | `CoinMiner` |
| File name | `93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05` |
| File type | `exe` |
| First seen | `2026-12-27 03:58:13` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, exe, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5ea267d8547db58cd35257ff292baf57` |
| SHA-1 | `cd3e7fae6228c5a05d705d0b3b4f6d85194b6860` |
| SHA-256 | `93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05` |
| SHA3-384 | `f305737780e7054b3207bcd95a8c1331b670479d755688f2ea9cfdcded55529769b81cfbd6e8294ad68a7e163b4004b0` |
| IMPHASH | `b24336f7d75fe40998e99bd6c824ea53` |
| TLSH | `T17D668D66B7A400E8C87BC13C864B9513E7F2B8165370ABDB16B456AD1F23BD15E3EB10` |
| SSDEEP | `98304:DeKE3q9ymJoGnJkTs1JlZ1LgrFjpiL3dvkkHspaM/RaU7v1jLDwcqtO1ZVMSfLzZ:D7GgrJApaM/Ras1cceOXZzzf6LIj` |
| ICON-DHASH | `f8e4b4d959d6c678` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_034_93c071da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05"
    family = "CoinMiner"
    file_name = "93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05"
    file_type = "exe"
    first_seen = "2026-12-27 03:58:13"
  condition:
    hash.sha256(0, filesize) == "93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05"
}
```

### Sample 35: `c684ab8837ac89f1`

| Field | Value |
|---|---|
| SHA-256 | `c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf` |
| Family label | `unknown` |
| File name | `c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf` |
| File type | `elf` |
| First seen | `2026-12-27 03:58:07` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b6dcd8510641d9641e98e47d4e9a8d1` |
| SHA-1 | `9eb81573cce062168f90220321036e99f0d2fd80` |
| SHA-256 | `c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf` |
| SHA3-384 | `475714019a2c162943fdb19dddf79b3493fc7fcdf7a9f16e36d1fc0244d43cc086e26dc811b264fd1ee04509f4432457` |
| TLSH | `T1C1954B57B9418E62CAD42ABEF56E528CB3031774D7C97106EE04DA383BDB58D0E3AB44` |
| TELFHASH | `t170413f0670bd88fdbcc2e4209cdc26816247ac376950af84fe14c8d9827b447b926c0e` |
| SSDEEP | `24576:QQn2cJ1yYiC8X26uFU3laT3K1h/RG74O61w2LiZQupson2SJETPFndQKEFmYi8U4:P24iv2FaVcc1z1I2SJETPFndQ1FmY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_c684ab88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf"
    family = "unknown"
    file_name = "c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf"
    file_type = "elf"
    first_seen = "2026-12-27 03:58:07"
  condition:
    hash.sha256(0, filesize) == "c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf"
}
```

### Sample 36: `9b572d77f3c3783c`

| Field | Value |
|---|---|
| SHA-256 | `9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c` |
| Family label | `unknown` |
| File name | `9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c` |
| File type | `elf` |
| First seen | `2026-12-27 03:53:50` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Kinsing` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0cb424d1d14d21b50ee83fa8f895958f` |
| SHA-1 | `07611cfb7ccc070ef658447fea7ac3d4fc5880c4` |
| SHA-256 | `9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c` |
| SHA3-384 | `e1f7126f8f02d0bdba7eaf4dce53568d7b890549ba094a234850cbe10788dc0529c84a8a5baa24d37b923ab1508b4eb5` |
| TLSH | `T1C2666B90FB08A126DA4B0A324CB30F74B3506D46D1E4895F570AF76F49B2AF6694FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:3HPEhggslhiEF0LKCz3hZa2QUWAAoYg/npczFOu77Sf5oHHEt5EW:i7slhiq0LKCzit5oIpSf6nEjEW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_9b572d77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c"
    family = "unknown"
    file_name = "9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c"
    file_type = "elf"
    first_seen = "2026-12-27 03:53:50"
  condition:
    hash.sha256(0, filesize) == "9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c"
}
```

### Sample 37: `e12c0a4ce676e2d8`

| Field | Value |
|---|---|
| SHA-256 | `e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1` |
| Family label | `Mirai` |
| File name | `e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1` |
| File type | `elf` |
| First seen | `2026-12-27 03:52:05` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4bb3211fbf1cbf5bc4f95e4aa90142e6` |
| SHA-1 | `1e467c3ac69409758e34e46796831d470d6fda64` |
| SHA-256 | `e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1` |
| SHA3-384 | `c8f46f534b2136f323f919594ced3d695c51471e2def56f1985fb77fd6800f92b3b2c764d765ddd208173cddd3dbef22` |
| TLSH | `T18744398AFD81AF25D5C5227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_e12c0a4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1"
    family = "Mirai"
    file_name = "e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1"
    file_type = "elf"
    first_seen = "2026-12-27 03:52:05"
  condition:
    hash.sha256(0, filesize) == "e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1"
}
```

### Sample 38: `4e4977f4d4f1a1dd`

| Field | Value |
|---|---|
| SHA-256 | `4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2` |
| Family label | `Mirai` |
| File name | `4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2` |
| File type | `elf` |
| First seen | `2026-12-27 03:51:41` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1549642ae9b9ed39ad78efb927bc9bd6` |
| SHA-1 | `452fbd81786b2582b9dd429454c47b3d8c0c5965` |
| SHA-256 | `4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2` |
| SHA3-384 | `19e5a8fce6055130eb9696a5ced03de4957eecabfe0b94b4648bc2c25336371f7d4d4d01c5b4f8cd1e1a7a23a1c5b97c` |
| TLSH | `T1DCC3089BBC91EE654AC0177BFE2E418E330327B4D2DF71139D141F58B68A94F0E6A642` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEj:T2s/gAWuboqsJ9xcJxspJBqQgTj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_4e4977f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2"
    family = "Mirai"
    file_name = "4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:41"
  condition:
    hash.sha256(0, filesize) == "4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2"
}
```

### Sample 39: `47802d665b08e1b6`

| Field | Value |
|---|---|
| SHA-256 | `47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313` |
| Family label | `Mirai` |
| File name | `47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313` |
| File type | `elf` |
| First seen | `2026-12-27 03:51:34` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `526328ba481694cda596d76318e98c01` |
| SHA-1 | `53e91e4794b71002c8b08d8a66dc8d9af7da112b` |
| SHA-256 | `47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313` |
| SHA3-384 | `e78af0782392150e1594818db5f4d1229c288390d1fd716c7fde4661f60e6fe45e94834f50d468c5b1dc2a32fa1901a2` |
| TLSH | `T1E514198AFC81AF5596C127BBFE2E418A331317B8D2EE71129D145F2477CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqv:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_039_47802d66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313"
    family = "Mirai"
    file_name = "47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:34"
  condition:
    hash.sha256(0, filesize) == "47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313"
}
```

### Sample 40: `376378a4379efa02`

| Field | Value |
|---|---|
| SHA-256 | `376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052` |
| Family label | `Mirai` |
| File name | `376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052` |
| File type | `elf` |
| First seen | `2026-12-27 03:51:27` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ead34a9c8f9c26ad3c80fb6e0a31d40c` |
| SHA-1 | `ecdcf0c352d77c2d6d9be5bb4c5fa98c87ffa736` |
| SHA-256 | `376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052` |
| SHA3-384 | `6181dd8597052ce05ceccb0d2048b8be60026f57e2f387d31f6fb2b8e2156ed9746817a74e17dfc52f9596b490030f9f` |
| TLSH | `T15114194AFD81AF1586C527BBFE2E418A331317B8D2EE71129D145F2877CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDP8:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_376378a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052"
    family = "Mirai"
    file_name = "376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:27"
  condition:
    hash.sha256(0, filesize) == "376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052"
}
```

### Sample 41: `bfd93dbb8387e254`

| Field | Value |
|---|---|
| SHA-256 | `bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000` |
| Family label | `Mirai` |
| File name | `bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000` |
| File type | `elf` |
| First seen | `2026-12-27 03:51:10` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e79de9bdd3743973c17bd6175fd8a41` |
| SHA-1 | `b6233a227a886cf441dc5d7fc6e29b1b91b9112b` |
| SHA-256 | `bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000` |
| SHA3-384 | `86d7ab8b9bb44eef2d003a61e8afb2fcbe32299db166caced9c4548eaa23794f10facf2676d2bd4d3a63cd100a472f4f` |
| TLSH | `T17244398AFD81AF25D5C5227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJh:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_bfd93dbb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000"
    family = "Mirai"
    file_name = "bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:10"
  condition:
    hash.sha256(0, filesize) == "bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000"
}
```

### Sample 42: `d2ac3640afefe489`

| Field | Value |
|---|---|
| SHA-256 | `d2ac3640afefe489ffb3133bb75783e9d2747ada299fe6a9c125372c4068bae9` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 03:50:56` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b9eafa9bbd8e3b48b48bf59bfe0edab` |
| SHA-1 | `07c5665bb8ca4552bf56c80059f1582b823aed12` |
| SHA-256 | `d2ac3640afefe489ffb3133bb75783e9d2747ada299fe6a9c125372c4068bae9` |
| SHA3-384 | `62494f31b32c8ce48166fc0815b8cda7efe3d58bfaa751fb0552b9743981265a7d4a9e8211a46580e6277128b5a3d0a6` |
| TLSH | `T1B5E09BF9AC384825714DAA7CF24904D59D43493E5D61225592F11D16603D139627C23D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oP2jnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7X+jlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_d2ac3640
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2ac3640afefe489ffb3133bb75783e9d2747ada299fe6a9c125372c4068bae9"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:56"
  condition:
    hash.sha256(0, filesize) == "d2ac3640afefe489ffb3133bb75783e9d2747ada299fe6a9c125372c4068bae9"
}
```

### Sample 43: `3cf4f032fd9869ad`

| Field | Value |
|---|---|
| SHA-256 | `3cf4f032fd9869ad695de783c9dc05cfd6a8676730d0b43801ef994b550f0f3f` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 03:50:48` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43a10af1068ad180126704e279b13934` |
| SHA-1 | `8aa2b375ab95600e7dd3d6077a1e42847da1c404` |
| SHA-256 | `3cf4f032fd9869ad695de783c9dc05cfd6a8676730d0b43801ef994b550f0f3f` |
| SHA3-384 | `b60498fff52ac525cdd5220637dc149819f4efb66e423f710de9c42b1bcb5a8776c583ed943a25fbd2a54afb4f79aac1` |
| TLSH | `T1E3E09BFAAC384825714DAA7CF54904D99D43453E5E61216992F20D16603D239663823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPZqinCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XxqilJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_3cf4f032
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3cf4f032fd9869ad695de783c9dc05cfd6a8676730d0b43801ef994b550f0f3f"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:48"
  condition:
    hash.sha256(0, filesize) == "3cf4f032fd9869ad695de783c9dc05cfd6a8676730d0b43801ef994b550f0f3f"
}
```

### Sample 44: `8da6b1ecd488a2c4`

| Field | Value |
|---|---|
| SHA-256 | `8da6b1ecd488a2c4df528cd9aae82a8b75793c2a36da0d454e24dc21643d5013` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 03:50:41` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f31d99f1ecce9a5f546c682d14aca98a` |
| SHA-1 | `241043c63e6f6836bc7980c881ebc5f7c2b2ada4` |
| SHA-256 | `8da6b1ecd488a2c4df528cd9aae82a8b75793c2a36da0d454e24dc21643d5013` |
| SHA3-384 | `346521b123aa2b1379338dada810c76b77f2f2227bf6c7aa08bdf78462793276a88e6e7d60447aff98571ca5996073ad` |
| TLSH | `T1CFE09BFEBC388825714DA97CF24D04D59D43453E9D61215596F11D16A03D239633823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPBZUnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XIlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_8da6b1ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8da6b1ecd488a2c4df528cd9aae82a8b75793c2a36da0d454e24dc21643d5013"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:41"
  condition:
    hash.sha256(0, filesize) == "8da6b1ecd488a2c4df528cd9aae82a8b75793c2a36da0d454e24dc21643d5013"
}
```

### Sample 45: `800c0948091a4a19`

| Field | Value |
|---|---|
| SHA-256 | `800c0948091a4a1951d343af03d50af1cdd70bce79746b66210274a3f786abde` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 03:50:33` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `340f298e96862fe2134776cf1af705cd` |
| SHA-1 | `52e2cc43ed4bf165344476528b3df9ce9c5a3619` |
| SHA-256 | `800c0948091a4a1951d343af03d50af1cdd70bce79746b66210274a3f786abde` |
| SHA3-384 | `bf1181ad39b9a223ea1132f5f9d2c80dc4c651e89ef1982c1d15ba71d2dbcf58c84a5eb0133cd08b72d1dfd9673611da` |
| TLSH | `T1AEE09BF97C388825714DAA7CF24A04D59D83453F5D66215592F10D16603D539623823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPDwhPnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XIlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_800c0948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "800c0948091a4a1951d343af03d50af1cdd70bce79746b66210274a3f786abde"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:33"
  condition:
    hash.sha256(0, filesize) == "800c0948091a4a1951d343af03d50af1cdd70bce79746b66210274a3f786abde"
}
```

### Sample 46: `42ca467431deee06`

| Field | Value |
|---|---|
| SHA-256 | `42ca467431deee06fd11c6b7be69e4d48feab7b6e52340a17f582361544750b8` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 03:50:25` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `715001bd340c1f9b404fbd51dc24069f` |
| SHA-1 | `0de69d90e4dea051fe2ab0367b084063fcc7b838` |
| SHA-256 | `42ca467431deee06fd11c6b7be69e4d48feab7b6e52340a17f582361544750b8` |
| SHA3-384 | `49294f5e8a7b4b28517aec4befcf863e5ac4fc649b8615460077d8025b1d8f254fc76219c79656eaf363485f3bed72a3` |
| TLSH | `T106E02BF97C388825310EA93CF14A04C98D43443E5D21211592F10D16603C138223C23C` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPAnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XYlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_42ca4674
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42ca467431deee06fd11c6b7be69e4d48feab7b6e52340a17f582361544750b8"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:25"
  condition:
    hash.sha256(0, filesize) == "42ca467431deee06fd11c6b7be69e4d48feab7b6e52340a17f582361544750b8"
}
```

### Sample 47: `ac56b0a885041111`

| Field | Value |
|---|---|
| SHA-256 | `ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072` |
| Family label | `unknown` |
| File name | `ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072.exe` |
| File type | `exe` |
| First seen | `2026-12-27 03:46:52` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `144d0cb486b38b84beb88d620d4b9c38` |
| SHA-1 | `7796f98da07b2e1d17a85e52e3bea30a69cb6bea` |
| SHA-256 | `ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072` |
| SHA3-384 | `10196c8d614321f025454351d79186c5315a9845df7470a3281df0d3976484688ec1761232383317a8a1d9430c04851e` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1F4E5E11576E08576E9BF8B7888614118DB35F8629B75EBCF17C009EA0E23BD09E39713` |
| SSDEEP | `49152:6hdP7w1XvA9qLPiSijte5ezzyO4bO3BcGTqxjAZ3qfueeBUiVJpJ50ZtMJXqojEz:6j0XvAYLKSiYQqbO+GTqQheeNutX` |
| ICON-DHASH | `58f8ba92d2ecf870` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_ac56b0a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072"
    family = "unknown"
    file_name = "ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:46:52"
  condition:
    hash.sha256(0, filesize) == "ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072"
}
```

### Sample 48: `d604ba039f4dd523`

| Field | Value |
|---|---|
| SHA-256 | `d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8` |
| Family label | `unknown` |
| File name | `d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8.exe` |
| File type | `exe` |
| First seen | `2026-12-27 03:41:56` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a18b781bc0ab3f84c1015c0fa8bac8dd` |
| SHA-1 | `41ab067ac30ced91bb686e637275fd384910cef2` |
| SHA-256 | `d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8` |
| SHA3-384 | `9c4c9b7efd61ab7da3c2d4cabfd2c1ec8d58ea681651f97c856747630ad02fb07c7aa01d48c8e2b3cf2260be21063a34` |
| TLSH | `T137D633167660D869D23DD339C4114985AAF232B7B77AC74F34EBADAC18B1731DA0930B` |
| SSDEEP | `393216:SRIKaCXuHIEARP5V5wMCFfFpRdTnMePE2:SpaC+oEWEFndTtE2` |
| ICON-DHASH | `a22b6d65445569a2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_d604ba03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8"
    family = "unknown"
    file_name = "d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:41:56"
  condition:
    hash.sha256(0, filesize) == "d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8"
}
```

### Sample 49: `c4af56522a1f0338`

| Field | Value |
|---|---|
| SHA-256 | `c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad` |
| Family label | `unknown` |
| File name | `c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad` |
| File type | `elf` |
| First seen | `2026-12-27 03:41:07` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Kinsing` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `969395348ee6e930ea294d9637a77f30` |
| SHA-1 | `92da39ebd6b64602ef6fa21d7895d09bf592c617` |
| SHA-256 | `c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad` |
| SHA3-384 | `0b9dc4287f712da9bd51a5c0e1382798a124be824ed4c32775f752312fdcc19765ee89d530f3e41bc6da525aa181183c` |
| TLSH | `T1E0761951BEC26B9BC5CC037945ED225662503E454AA5432323B8E7EC3E7773CAF9A84C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:diOCviUIv5Ib/fS9Qj66q0Uf8u0Y4ucXbHRGHxDEg5ED:dZU1IhIb/fS99HIUXED` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_c4af5652
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad"
    family = "unknown"
    file_name = "c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad"
    file_type = "elf"
    first_seen = "2026-12-27 03:41:07"
  condition:
    hash.sha256(0, filesize) == "c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad"
}
```

### Sample 50: `ce4acee6666745fc`

| Field | Value |
|---|---|
| SHA-256 | `ce4acee6666745fc1029ca0acb79842dff9bfa5dbcc6714d5c06b5006c2a9195` |
| Family label | `unknown` |
| File name | `yoi-cinema.apk` |
| File type | `apk` |
| First seen | `2026-12-27 03:37:54` |
| Reporter | `masaomi346` |
| Tags | `apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `451b9ed63cf8d652992b533d9111b9d5` |
| SHA-1 | `f856a8cd47b2d28c3a5420b718331b60143f4267` |
| SHA-256 | `ce4acee6666745fc1029ca0acb79842dff9bfa5dbcc6714d5c06b5006c2a9195` |
| SHA3-384 | `7af455a7e5baf645467e9af2dd522cbcc8aa3dd6d402d05b00aeec9067cc6f83c6ef4156f7b6e61d746ce6565eb34841` |
| TLSH | `T1B99623440E6E8D1EF1D7077367540A6580AB72789115BEFFA060EF0E768BEEA654C3B0` |
| SSDEEP | `196608:0vsqy4jVCaVqO58xmQ9kwUamFBTsuGVPc/DW1tAT2:00jWV3Vf58xd93uTshVcbGtU2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_ce4acee6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce4acee6666745fc1029ca0acb79842dff9bfa5dbcc6714d5c06b5006c2a9195"
    family = "unknown"
    file_name = "yoi-cinema.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:37:54"
  condition:
    hash.sha256(0, filesize) == "ce4acee6666745fc1029ca0acb79842dff9bfa5dbcc6714d5c06b5006c2a9195"
}
```

### Sample 51: `1c64919590540af1`

| Field | Value |
|---|---|
| SHA-256 | `1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c` |
| Family label | `unknown` |
| File name | `1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c` |
| File type | `elf` |
| First seen | `2026-12-27 03:35:59` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Kinsing` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7e2b3387c152f95dfaef05b770f9ffa` |
| SHA-1 | `72eab7f70241483e66a57beb835d31daf70813de` |
| SHA-256 | `1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c` |
| SHA3-384 | `e14283c8216d58a893751818e76b6282e8744cf4c45cb1859515c7e1478bb507df66f0fe185e70547b459a5992b3ec03` |
| TLSH | `T1C4760908ACC43FE6C46C5A7498EAC95222B06D144BF1476A61A5FFE9BC772347F4788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:3yUQ6OJ2TqNi2Sm7rzjybPIqP4hH5tmZexYt2OtqKqEg5ES:i7jrzkwqPYMqxES` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_1c649195
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c"
    family = "unknown"
    file_name = "1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c"
    file_type = "elf"
    first_seen = "2026-12-27 03:35:59"
  condition:
    hash.sha256(0, filesize) == "1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c"
}
```

### Sample 52: `fe289248a97423c1`

| Field | Value |
|---|---|
| SHA-256 | `fe289248a97423c14a3a05777202586c85d621a8c241d65d7107a2dcf11f739a` |
| Family label | `SalatStealer` |
| File name | `MoonShaders.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:30:46` |
| Reporter | `lukasch` |
| Tags | `crypter, loader, logitech-spoof, pe64, roblox, SalatStealer, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `486fdce4cfe71d379eacf91837597b63` |
| SHA-1 | `efad2ea5396b60771d16122d736529d31c8a34b7` |
| SHA-256 | `fe289248a97423c14a3a05777202586c85d621a8c241d65d7107a2dcf11f739a` |
| SHA3-384 | `b5716cc560919870a85cf2b5936fa4dd1ea967293c156bf08ca8d966530fc97c219e5d99bf1045d5a02c4be5b177c603` |
| TLSH | `T1B247332560EE360DBE9EE48CCF05B1216A782F97CBFD7C22B156C298CCF521E14B6945` |
| SSDEEP | `393216:HkFmx7ydWTDIP1eTeM8W6wRntvrg7odklDVlGOT+FasDwwCzHf7qA1GesX:Cmxu1wj6wR5rg2kRVV+IsDpAAV` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_052_fe289248
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe289248a97423c14a3a05777202586c85d621a8c241d65d7107a2dcf11f739a"
    family = "SalatStealer"
    file_name = "MoonShaders.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:30:46"
  condition:
    hash.sha256(0, filesize) == "fe289248a97423c14a3a05777202586c85d621a8c241d65d7107a2dcf11f739a"
}
```

### Sample 53: `434f1dbdefba45fb`

| Field | Value |
|---|---|
| SHA-256 | `434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be` |
| Family label | `unknown` |
| File name | `434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be` |
| File type | `elf` |
| First seen | `2026-12-27 03:23:26` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `952e22fe87b36fa53cf6e1fcd0283df9` |
| SHA-1 | `e48720bb7a92961c71eba023a498dd08e22a8059` |
| SHA-256 | `434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be` |
| SHA3-384 | `ca8751cbb61e954f3427e75e541f2fefe48e23bccbb8c6b4d7395be24e2af552f3fa6ce789543b157abb09325dab6e13` |
| TLSH | `T19DF02E9B679CADE7E9BC27F80C0F33786793E412120193DB120A21229C93EC00FA2840` |
| SSDEEP | `6:Btk/tKP2Sl/4lXYls1wzFkrc0BMZzaqnMDD9BfhOlr0OMqDUGPselM:BX7toXIs1lY0OzOffoKYUAs6M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_434f1dbd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be"
    family = "unknown"
    file_name = "434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be"
    file_type = "elf"
    first_seen = "2026-12-27 03:23:26"
  condition:
    hash.sha256(0, filesize) == "434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be"
}
```

### Sample 54: `591b3a21efc3f78f`

| Field | Value |
|---|---|
| SHA-256 | `591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6` |
| Family label | `unknown` |
| File name | `591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6.exe` |
| File type | `exe` |
| First seen | `2026-12-27 03:22:05` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `60b04e2d68b95077107dd3126eae7eca` |
| SHA-1 | `d920aa87ed71e139b9a4d771325fb52c94f9b964` |
| SHA-256 | `591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6` |
| SHA3-384 | `849e096ca2233027583aa88714e5560ce4640e405c7bc9141ff499cabd219fdd658db74c72fd11183e77d8927548c6e4` |
| IMPHASH | `07640a5aab542912d3987fba8a4e719f` |
| TLSH | `T1A2F39E1776E251BCC13BDB74C5E646B29631B4621930AC7E1B94CB312E22D20EF2DF69` |
| SSDEEP | `3072:5c448ql3nh1t/nPM2Mr/tj1pThovNa7h6psatA4lt0/psWSfzf5c5woQz9JiyXDx:5T4r3nt/76lj1piNh2uFWSfzfi5kBDhT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_591b3a21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6"
    family = "unknown"
    file_name = "591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:22:05"
  condition:
    hash.sha256(0, filesize) == "591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6"
}
```

### Sample 55: `a572834c1922f61d`

| Field | Value |
|---|---|
| SHA-256 | `a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53` |
| Family label | `Mirai` |
| File name | `a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53` |
| File type | `elf` |
| First seen | `2026-12-27 03:20:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47aa7da664eec3f092d4c32cf3c33cd2` |
| SHA-1 | `effe14fa94e11335496c65bf1ee0fb1b245b9bce` |
| SHA-256 | `a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53` |
| SHA3-384 | `8dc7260186e2b2c62c29b36eb7def5c592e476908b235a5bcae4e4dc21931e2feb73affd2894c32c3445e18d9fbdfa1f` |
| TLSH | `T1A7041A8AFD81AF1586C527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E76542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPs:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_a572834c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53"
    family = "Mirai"
    file_name = "a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53"
    file_type = "elf"
    first_seen = "2026-12-27 03:20:20"
  condition:
    hash.sha256(0, filesize) == "a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53"
}
```

### Sample 56: `ab4ab30c762316a1`

| Field | Value |
|---|---|
| SHA-256 | `ab4ab30c762316a14855f08be487ad33141a298be3a026f4c8c682a88542eaaf` |
| Family label | `unknown` |
| File name | `0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:16:32` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, http, persistence, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fe1a10425a972d81cb02a0416bdd5d58` |
| SHA-1 | `96e316166a82fa055b5a3d3d7d464c3ee02cbe7f` |
| SHA-256 | `ab4ab30c762316a14855f08be487ad33141a298be3a026f4c8c682a88542eaaf` |
| SHA3-384 | `589cf9a1c8f7227a2f4c34ef4f2381590afb4926d0907e0a763bd859c53c854b80ee1ac09a9de19a1e77b2fb6486ed44` |
| TLSH | `T1B06302DD1D0EA5B1AF27D6FCB2600244E892F3B67494436F6D859A30DFD8B293279128` |
| SSDEEP | `1536:Xy0Bkj8lD+crmQUjMKegHh52WeBdlQ9rtU0W4bX6Qf+/Sl:iWVmUKegHh5VeJUthbX6Q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_ab4ab30c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab4ab30c762316a14855f08be487ad33141a298be3a026f4c8c682a88542eaaf"
    family = "unknown"
    file_name = "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:16:32"
  condition:
    hash.sha256(0, filesize) == "ab4ab30c762316a14855f08be487ad33141a298be3a026f4c8c682a88542eaaf"
}
```

### Sample 57: `e06f820b02dd8ba4`

| Field | Value |
|---|---|
| SHA-256 | `e06f820b02dd8ba41c3e5f72d6745c3807a903c6f0427795e040ead7d0b09928` |
| Family label | `unknown` |
| File name | `82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:16:27` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, http, persistence, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38b27190d1ca84913942147e4eed872f` |
| SHA-1 | `47f3b07782d1e72bca7f31582512862302766440` |
| SHA-256 | `e06f820b02dd8ba41c3e5f72d6745c3807a903c6f0427795e040ead7d0b09928` |
| SHA3-384 | `d45409afc4e01990d43c5eacba5583c41c0496eb77817c10fe10f3f66c52869c35cdf6f1987dce94c5c520607ecf929f` |
| TLSH | `T19563023B0EC3DC2CC9BCEC24AA5C5536619E010CDBAD675FC7EE94AFCA094468CE4659` |
| SSDEEP | `1536:4AS6md0r/wctTuszQuZu1mZ87+h04zCEyYBrfzkpRSweBlFP:YE7tTuscCuqCw2RZA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_e06f820b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e06f820b02dd8ba41c3e5f72d6745c3807a903c6f0427795e040ead7d0b09928"
    family = "unknown"
    file_name = "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:16:27"
  condition:
    hash.sha256(0, filesize) == "e06f820b02dd8ba41c3e5f72d6745c3807a903c6f0427795e040ead7d0b09928"
}
```

### Sample 58: `301bec5a6870221c`

| Field | Value |
|---|---|
| SHA-256 | `301bec5a6870221c6cecfb85b38a4510d3c14498ccea22f5805558a52363f474` |
| Family label | `unknown` |
| File name | `e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:15:27` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, http, persistence, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6d25eca80daf50cc59989197632a6e87` |
| SHA-1 | `3237cf11e40ee2733f816a942fd9db4e8a2303fb` |
| SHA-256 | `301bec5a6870221c6cecfb85b38a4510d3c14498ccea22f5805558a52363f474` |
| SHA3-384 | `9070bdb9af4cdc5dff78ecfc0cbf1726e241a9d9bbf0e72c2fe114b89c5cb9e4bc37c511fff491edff67fdc04c74fd73` |
| TLSH | `T1605302681431ADD324D752D33B93D88B75EA3E4E764EB2A494F00D7D12ECAFE681924C` |
| SSDEEP | `1536:n0Gp3kMIoZgqg3W60RMzB3TSQY9Uf4MH6NUcA9/h9JXDyXG:nqWwka9tK2baNUl9/h9dCG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_301bec5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "301bec5a6870221c6cecfb85b38a4510d3c14498ccea22f5805558a52363f474"
    family = "unknown"
    file_name = "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:15:27"
  condition:
    hash.sha256(0, filesize) == "301bec5a6870221c6cecfb85b38a4510d3c14498ccea22f5805558a52363f474"
}
```

### Sample 59: `673fe5e232b8492d`

| Field | Value |
|---|---|
| SHA-256 | `673fe5e232b8492dc9855995f911add94ea0b4ef60085e8fb56b148ee790c0d2` |
| Family label | `unknown` |
| File name | `ShellSupportBCA2.dll` |
| File type | `exe` |
| First seen | `2026-12-27 03:10:41` |
| Reporter | `Cerberus_SOC` |
| Tags | `exe, MicrosoftStore, NexBoard, RAT, VantaRat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3649e433e07420ce3a812f598a24975` |
| SHA-1 | `e3775eda321a5ba8165a9313261907d0cbbd84c9` |
| SHA-256 | `673fe5e232b8492dc9855995f911add94ea0b4ef60085e8fb56b148ee790c0d2` |
| SHA3-384 | `60d88183935b9f06a49648640b0323778b8917cd9f5b2b7616db989c04963d79b1e4b404be55f790d200e8fe93c32fd2` |
| IMPHASH | `9f874720fc23bb1db10e14dcfd678f48` |
| TLSH | `T19E12E986998154EDDD5AC079AF831F20F7B2F220271168FF439293152FA1BE26B3C5C9` |
| SSDEEP | `192:lcAXJIKou/chla/lbrp/9GA5xZwk5gXEmHi:TuK9/chsNGA7Ze0mC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_673fe5e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "673fe5e232b8492dc9855995f911add94ea0b4ef60085e8fb56b148ee790c0d2"
    family = "unknown"
    file_name = "ShellSupportBCA2.dll"
    file_type = "exe"
    first_seen = "2026-12-27 03:10:41"
  condition:
    hash.sha256(0, filesize) == "673fe5e232b8492dc9855995f911add94ea0b4ef60085e8fb56b148ee790c0d2"
}
```

### Sample 60: `8540c117bf6cf152`

| Field | Value |
|---|---|
| SHA-256 | `8540c117bf6cf1524c91664934ea6160b5b66ef32c5ebab27df04fa2840d0f26` |
| Family label | `unknown` |
| File name | `Multi_Roblox.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:10:40` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, infostealer, meowtool, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d89ad631d21ff39d8526736733cbbc8a` |
| SHA-1 | `ecc2b4e91a6c123e5af73aa4b680af298831a74f` |
| SHA-256 | `8540c117bf6cf1524c91664934ea6160b5b66ef32c5ebab27df04fa2840d0f26` |
| SHA3-384 | `28474a2a8a16b5cb30cc51eeb73df7996d5eee88ed15a78f5896303c7d6fc914d4a4f2283ee0a6d82e3b41c741f04864` |
| TLSH | `T1B1653316371ABC192305783070345CD2E2A89D15F092C9899367A964DC675B3EEFFA3B` |
| SSDEEP | `24576:jIcyGg5cK9oi5uZWS9WC4UnR3nzlwOkwDIZa09Y5AFpRslm/x9pR5o:jI6YcKCi5W9WEHwOpUZa75g+Ix9pM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_8540c117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8540c117bf6cf1524c91664934ea6160b5b66ef32c5ebab27df04fa2840d0f26"
    family = "unknown"
    file_name = "Multi_Roblox.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:10:40"
  condition:
    hash.sha256(0, filesize) == "8540c117bf6cf1524c91664934ea6160b5b66ef32c5ebab27df04fa2840d0f26"
}
```

### Sample 61: `0455d7efa368fb69`

| Field | Value |
|---|---|
| SHA-256 | `0455d7efa368fb6982cdb569cc9bacd512a22564746f0c45b1e3c7c9691c81a7` |
| Family label | `unknown` |
| File name | `Game_Copier.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:10:35` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, infostealer, meowtool, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c436242d727928cb64667f334e3aa238` |
| SHA-1 | `a6cbeb38c273695a4ed0657b6ae31ebe0749cd62` |
| SHA-256 | `0455d7efa368fb6982cdb569cc9bacd512a22564746f0c45b1e3c7c9691c81a7` |
| SHA3-384 | `63f2ef26d2fed0ead105583fc0d8732593b9578bf460df7904cb17327626e4f117420cdab8503771fe391357b4c23a51` |
| TLSH | `T1BE65331A3719BD1D2205783071345CD2E2A88D11F093C99A9367A964DC674B3EEFFA3B` |
| SSDEEP | `24576:qzIcyGg5cK9oi5uZWS9WC4UnR3nzlwOkwDIZa09Y5AFpRslm/x9pR5c:qzI6YcKCi5W9WEHwOpUZa75g+Ix9p4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_0455d7ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0455d7efa368fb6982cdb569cc9bacd512a22564746f0c45b1e3c7c9691c81a7"
    family = "unknown"
    file_name = "Game_Copier.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:10:35"
  condition:
    hash.sha256(0, filesize) == "0455d7efa368fb6982cdb569cc9bacd512a22564746f0c45b1e3c7c9691c81a7"
}
```

### Sample 62: `dcd2a0aeb9753137`

| Field | Value |
|---|---|
| SHA-256 | `dcd2a0aeb9753137f0a6599ef45f92f2fbdfd1a7f7299ce863082d44777ca4d1` |
| Family label | `unknown` |
| File name | `OfficeSync446C.dat` |
| File type | `dll` |
| First seen | `2026-12-27 03:10:30` |
| Reporter | `Cerberus_SOC` |
| Tags | `dll, MicrosoftStore, NexBoard, RAT, VantaRat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a9b21cd783641c031db1d0baa95d05f` |
| SHA-1 | `441331b46c1747c5f9cc019dceb5555fc75b3183` |
| SHA-256 | `dcd2a0aeb9753137f0a6599ef45f92f2fbdfd1a7f7299ce863082d44777ca4d1` |
| SHA3-384 | `e1ed05da3ae1a3634d06876bbb16db030ad8c675d5e0a1fb7366a0fd82e396f214e5ffc2c035daab2c1e702a82590e28` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T1AF823A49B7EC4B24E5FF0E3D49B142701AB5BA073E22FB4D1DE1109E2D327908951BE6` |
| SSDEEP | `384:Lrx2tpGu9MfUrHL7F9yyqs/UD+TbaArI/4+3gjHl4:Lrx2tp2UrHX2ts/pT+ArIp3sHl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_dcd2a0ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcd2a0aeb9753137f0a6599ef45f92f2fbdfd1a7f7299ce863082d44777ca4d1"
    family = "unknown"
    file_name = "OfficeSync446C.dat"
    file_type = "dll"
    first_seen = "2026-12-27 03:10:30"
  condition:
    hash.sha256(0, filesize) == "dcd2a0aeb9753137f0a6599ef45f92f2fbdfd1a7f7299ce863082d44777ca4d1"
}
```

### Sample 63: `aa6e16031ab398ab`

| Field | Value |
|---|---|
| SHA-256 | `aa6e16031ab398ab3180ab43844de7a8bd7343adef009a2f8259d0fdb8533770` |
| Family label | `unknown` |
| File name | `Roblox_Shaders.zip` |
| File type | `zip` |
| First seen | `2026-12-27 03:10:29` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, infostealer, meowtool, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `65b6a62de3a9c707d26b2a720b89ac8b` |
| SHA-1 | `acc242ce1831fbc63ca982ab81d7058c9be52fc4` |
| SHA-256 | `aa6e16031ab398ab3180ab43844de7a8bd7343adef009a2f8259d0fdb8533770` |
| SHA3-384 | `7f6bf66dad3fa28e7360de9318788e949ed9ef2e412b2febb5f02bec192eb5f63acfd8633fdecb8a0bd6886e29bd716a` |
| TLSH | `T1CA653316371ABC292605783070345CD2E2AC8D15F093C99A9357A964DC674B3EEFFA3B` |
| SSDEEP | `24576:7IcyGg5cK9oi5uZWS9WC4UnR3nzlwOkwDIZa09Y5AFpRslm/x9pR5lW:7I6YcKCi5W9WEHwOpUZa75g+Ix9pA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_aa6e1603
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa6e16031ab398ab3180ab43844de7a8bd7343adef009a2f8259d0fdb8533770"
    family = "unknown"
    file_name = "Roblox_Shaders.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:10:29"
  condition:
    hash.sha256(0, filesize) == "aa6e16031ab398ab3180ab43844de7a8bd7343adef009a2f8259d0fdb8533770"
}
```

### Sample 64: `c4d08fd4b71e7474`

| Field | Value |
|---|---|
| SHA-256 | `c4d08fd4b71e74743fc759d34f07e7c695c7c75a78e4d11b7c204a3acde522eb` |
| Family label | `unknown` |
| File name | `VantaRat.exe` |
| File type | `exe` |
| First seen | `2026-12-27 03:10:18` |
| Reporter | `Cerberus_SOC` |
| Tags | `exe, MicrosoftStore, NexBoard, RAT, VantaRat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c86b1bae90c6ce6270df654b8c0ecdf` |
| SHA-1 | `197369b612461c4c2ea9775fee2f0062d6ee12b4` |
| SHA-256 | `c4d08fd4b71e74743fc759d34f07e7c695c7c75a78e4d11b7c204a3acde522eb` |
| SHA3-384 | `6acd7190dd4608c4536c8a9db2ff1976f6ace12d91982ea862ff19e37943b6af4b0231aec3c7bc274a49a21de96140a2` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T11E057B0027E88A6FE3EE6732F271441947B7F556B563E78F5A40A4F91C22B4AAC10773` |
| SSDEEP | `12288:VpxyjsDtreCfyPoVFJROZ6qHRpdAIbM17asMzHvgpSVJRO:hyjMVfyP6b0kqxpmIo17JMzHIkR` |
| ICON-DHASH | `61c0c4727824d0e0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_c4d08fd4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d08fd4b71e74743fc759d34f07e7c695c7c75a78e4d11b7c204a3acde522eb"
    family = "unknown"
    file_name = "VantaRat.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:10:18"
  condition:
    hash.sha256(0, filesize) == "c4d08fd4b71e74743fc759d34f07e7c695c7c75a78e4d11b7c204a3acde522eb"
}
```

### Sample 65: `58795603e49ab34b`

| Field | Value |
|---|---|
| SHA-256 | `58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8` |
| Family label | `unknown` |
| File name | `58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8.apk` |
| File type | `apk` |
| First seen | `2026-12-27 03:10:05` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ac78f86e8fc61b797a4b0ac33272bb0` |
| SHA-1 | `cd06d87c010b642a45f85b47855abb2a5c97569d` |
| SHA-256 | `58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8` |
| SHA3-384 | `2552edbb3b6fd404afd2115efc083aa680ba08cd77ea634e18606b84c10ffb60512fe033d719a357b2863e19d8c5ca97` |
| TLSH | `T19C3733F55160A680C58D6CFE13A2466239ED0D531FE2E70C7A77CF92B92C1D05C8FA9A` |
| SSDEEP | `393216:Iz1zQGySllkx/QwceKGetPXoVfC3xtHgZht+KtrxgMVUaOaLcd8ioIqtyKp9lqUp:IVyclMYwJKHtP4RC3xtuhdYuLzCoxlp1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_58795603
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8"
    family = "unknown"
    file_name = "58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:10:05"
  condition:
    hash.sha256(0, filesize) == "58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8"
}
```

### Sample 66: `9aff606f6dbb72c6`

| Field | Value |
|---|---|
| SHA-256 | `9aff606f6dbb72c6b899fe7cf2b84e99b4a3d58df939862a8918f98191cd086e` |
| Family label | `unknown` |
| File name | `payload.bat` |
| File type | `bat` |
| First seen | `2026-12-27 03:09:58` |
| Reporter | `Cerberus_SOC` |
| Tags | `bat, MicrosoftStore, NexBoard, RAT, VantaRat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27a8ae506f709db96764bbb4e9c5d7f1` |
| SHA-1 | `46fa98c127d4cf6fa4d2269d06ccfa9a4d5f2932` |
| SHA-256 | `9aff606f6dbb72c6b899fe7cf2b84e99b4a3d58df939862a8918f98191cd086e` |
| SHA3-384 | `8a40d66e3f16db3012a30a3e7b9c2fee34277830e4f46f5034b8cb24145b4e7d4b0ca140cd5bd939a6da919dd53a4f22` |
| TLSH | `T1D33523764B082FDD0E2FB5F5B60CF6553CA8764749E1032763DC886134BA5B0DBA38A6` |
| SSDEEP | `24576:C9tfRFfj24fMBjWfqphNpNkXx8D7bVyFi2YYrfn:CPzfKVksz0x8vwn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `bat`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_9aff606f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9aff606f6dbb72c6b899fe7cf2b84e99b4a3d58df939862a8918f98191cd086e"
    family = "unknown"
    file_name = "payload.bat"
    file_type = "bat"
    first_seen = "2026-12-27 03:09:58"
  condition:
    hash.sha256(0, filesize) == "9aff606f6dbb72c6b899fe7cf2b84e99b4a3d58df939862a8918f98191cd086e"
}
```

### Sample 67: `275e0642d6dc9859`

| Field | Value |
|---|---|
| SHA-256 | `275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694` |
| Family label | `unknown` |
| File name | `275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694.apk` |
| File type | `apk` |
| First seen | `2026-12-27 03:09:30` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `44488b9d34cc2eb1668af0a9483ffe9e` |
| SHA-1 | `68bf0986c5285046d5f372781c7a425c7692ba11` |
| SHA-256 | `275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694` |
| SHA3-384 | `309f9b37d087332c3a72a213d900bd10e864cbea0cfa5bb5ec531dccf9ab32502a92406f92ca852c3e9b6d900fa93cdb` |
| TLSH | `T15017334611B2229BE83127B7714B479CA2A994BB09EBCF733A5FC7316F5587300D9A34` |
| SSDEEP | `393216:l8RMoRG2Rb/jlwl0iJc6ikr8HWJwtQoTvCjUBePH/EQ:SRMoRXJ/jl20BkrBJwP7BSB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_275e0642
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694"
    family = "unknown"
    file_name = "275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:09:30"
  condition:
    hash.sha256(0, filesize) == "275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694"
}
```

### Sample 68: `1230e2cc819ba348`

| Field | Value |
|---|---|
| SHA-256 | `1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02` |
| Family label | `unknown` |
| File name | `1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02.apk` |
| File type | `apk` |
| First seen | `2026-12-27 03:09:03` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b24312f82b2be2b01114807280dfb64` |
| SHA-1 | `4b6af11ed27737a9ea9e9b9edb240bbafd4a1d97` |
| SHA-256 | `1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02` |
| SHA3-384 | `d20a0be159b24eee6f61849112a8b74c9960217904c4f68f0d604d5f8a703c77259240c42fbd894fc3af5c8afb54d27c` |
| TLSH | `T12317338152CB686CF45B063F4A7C5B5AC93188698935005ABF3F95D9CFC98CECE3B1A4` |
| SSDEEP | `393216:NwdUklhvDUlUkwllSqlQ5C2DF+xOssXVtPQpGaEbvv/zPXoAgEK:NAvraMSqGvDFRlt4pJcvbfoAM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_1230e2cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02"
    family = "unknown"
    file_name = "1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:09:03"
  condition:
    hash.sha256(0, filesize) == "1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02"
}
```

### Sample 69: `09b613d62a341e99`

| Field | Value |
|---|---|
| SHA-256 | `09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250` |
| Family label | `unknown` |
| File name | `09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250.elf` |
| File type | `elf` |
| First seen | `2026-12-27 03:02:54` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10618913fe231f098da1a07952aa3eb0` |
| SHA-1 | `26f803457019c5dfd2548f49010af59ad5c12cc4` |
| SHA-256 | `09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250` |
| SHA3-384 | `fc1218d39d35ef32fc3aada4b091e09cae617a13bd944e92411871a70c5ba9eba63165d428a99fbdd773aeeac72b45d6` |
| TLSH | `T1E4E14482BDD6CE3BCCA9627A1673C6203372C951AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsbLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSveg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_09b613d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250"
    family = "unknown"
    file_name = "09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250.elf"
    file_type = "elf"
    first_seen = "2026-12-27 03:02:54"
  condition:
    hash.sha256(0, filesize) == "09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250"
}
```

### Sample 70: `e7d8e2f1bb052281`

| Field | Value |
|---|---|
| SHA-256 | `e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224` |
| Family label | `SNOWLIGHT` |
| File name | `e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224.bin` |
| File type | `macho` |
| First seen | `2026-12-27 02:57:51` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `44b4276fe61dae4e83c2e11eba23152a` |
| SHA-1 | `db34d14867d944a0e6a3f49b3cc69feb6b418c77` |
| SHA-256 | `e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224` |
| SHA3-384 | `5b77a0693f1e1a8a94f20bf57d429d510847e43c4aa33237c9145bb02766a3fe3a05597f7d761ac217c34a250c7fea97` |
| TLSH | `T16CF263239B1C5922C48C723C42BB6742A23BF1A145D677774B00872DAFCA3C5B9E5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7VHa4z1dgngS6BndngN/4B0:RUdp8j3jvpWK7RaMdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_070_e7d8e2f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224"
    family = "SNOWLIGHT"
    file_name = "e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224.bin"
    file_type = "macho"
    first_seen = "2026-12-27 02:57:51"
  condition:
    hash.sha256(0, filesize) == "e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224"
}
```

### Sample 71: `efeb41b46145c0a1`

| Field | Value |
|---|---|
| SHA-256 | `efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af` |
| Family label | `NanoCore` |
| File name | `791B8C8074DE99CFCECDEFBDAAF3C774.exe` |
| File type | `exe` |
| First seen | `2026-12-27 02:50:07` |
| Reporter | `abuse_ch` |
| Tags | `exe, NanoCore, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `791b8c8074de99cfcecdefbdaaf3c774` |
| SHA-1 | `5a045f860251db97e6f6b8a190f1cb11839c51dd` |
| SHA-256 | `efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af` |
| SHA3-384 | `52f1556a002eeb462ae681c6e94ea1d5b6037bfa063704dd7ae7b26718b0f9042163e63037775777df6a9b8766caa814` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T11764F12B2FE49994CEC92C30647A374813F8CC8744AAD7836DEC7DBDAA517C8D18859D` |
| SSDEEP | `6144:ru+rdxKERB7nPpuU8Dh1tUS/fqLaiU6xVB3Y8TTp6VmSyp7jkf:TdxK8B7nAU87tabNNTd6VnypU` |
| ICON-DHASH | `aa335975597963a6` |

#### Technical Assessment

- The sample is tracked as `NanoCore` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_NanoCore_071_efeb41b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af"
    family = "NanoCore"
    file_name = "791B8C8074DE99CFCECDEFBDAAF3C774.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:50:07"
  condition:
    hash.sha256(0, filesize) == "efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af"
}
```

### Sample 72: `9b543cbe28587e91`

| Field | Value |
|---|---|
| SHA-256 | `9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d` |
| Family label | `unknown` |
| File name | `9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d.exe` |
| File type | `exe` |
| First seen | `2026-12-27 02:47:43` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e7052c88222523e84f9af2683e8a5576` |
| SHA-1 | `928db9071b22d381f73af1bfd65928a7069b9273` |
| SHA-256 | `9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d` |
| SHA3-384 | `24ee36e5752125eb8d802af2a776e80e6f23cc7e2273e0685139e9ef146ad3d05e92ffd568e300773e52fccc5b725819` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1B696D0257EFA0129F1FBAFB43CF464D99FADB6633624965E1081470A8E11B40CE9173B` |
| SSDEEP | `196608:4Grwv92MkY2Xv92MkY22CLsDVjufnCmI2:oHklfHklrLGVjuvCo` |
| ICON-DHASH | `8e6bd47579d9659a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_9b543cbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d"
    family = "unknown"
    file_name = "9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:47:43"
  condition:
    hash.sha256(0, filesize) == "9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d"
}
```

### Sample 73: `2954cd87866b8a71`

| Field | Value |
|---|---|
| SHA-256 | `2954cd87866b8a7135f49829fbc15b87fcbae58a926433ab4f04a0b96030b49b` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-27 02:47:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `706fcb6cfc20081d1433ae5c4e062117` |
| SHA-1 | `d60f715a439637128386b83d1fb63d7360901cc3` |
| SHA-256 | `2954cd87866b8a7135f49829fbc15b87fcbae58a926433ab4f04a0b96030b49b` |
| SHA3-384 | `7a2a001fb177dd77bf700abb41c19c0acdb54aa0dc4fbb1cde005b1872fc50f64f878dbcb537b19db899d4081ce78a96` |
| TLSH | `T1A8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSn:SDjxB4m5n8XlaPWi+d+a4TjxQP4F` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_073_2954cd87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2954cd87866b8a7135f49829fbc15b87fcbae58a926433ab4f04a0b96030b49b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:47:07"
  condition:
    hash.sha256(0, filesize) == "2954cd87866b8a7135f49829fbc15b87fcbae58a926433ab4f04a0b96030b49b"
}
```

### Sample 74: `56c123d26bc5a582`

| Field | Value |
|---|---|
| SHA-256 | `56c123d26bc5a582664bf90a13018d5d3239921c7b084364be514df92196f2f1` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-27 02:47:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `70a75979a1b60bfaee2e26eb5da42e2d` |
| SHA-1 | `71352fcbf64255a4cdacff1aa5a866d9df5375a5` |
| SHA-256 | `56c123d26bc5a582664bf90a13018d5d3239921c7b084364be514df92196f2f1` |
| SHA3-384 | `b169e9cd4b523c568df4d7cb5df5c84fdb9dc3f905b46020d64964f347c940546feb4f430a2070145163c62f7f13c19f` |
| TLSH | `T15F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS5:SDjxB4m5n8XlaPWi+d+a4TjxQP4H` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_56c123d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56c123d26bc5a582664bf90a13018d5d3239921c7b084364be514df92196f2f1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:47:04"
  condition:
    hash.sha256(0, filesize) == "56c123d26bc5a582664bf90a13018d5d3239921c7b084364be514df92196f2f1"
}
```

### Sample 75: `2c48df529291d1ef`

| Field | Value |
|---|---|
| SHA-256 | `2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d` |
| Family label | `unknown` |
| File name | `2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d.apk` |
| File type | `apk` |
| First seen | `2026-12-27 02:42:32` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3385a454a672731362035edba94acd2c` |
| SHA-1 | `af5d803d7cdab726e27affbe2153f520bfd45691` |
| SHA-256 | `2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d` |
| SHA3-384 | `f5d9c495d64578c605b4e4df06e02fcd69620c2c2923dd0f28235baa79f5fe40ebc3ac1c5bb7e7da16bea8e9330a76fa` |
| TLSH | `T18B1733C8905FBE00C7C1387664AA25F85549D483418F9A243F6EB7741F87B9B1BB2AF4` |
| SSDEEP | `393216:sb2zT2oJGf5VJxMzPaABtV4Hp7kjtsdGHUnXab9eO5Dx9Wfi0Es:sb2zTUffJ6zaABtS7kPYXqPxAfiS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_2c48df52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d"
    family = "unknown"
    file_name = "2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d.apk"
    file_type = "apk"
    first_seen = "2026-12-27 02:42:32"
  condition:
    hash.sha256(0, filesize) == "2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d"
}
```

### Sample 76: `e4502da6a54ddf78`

| Field | Value |
|---|---|
| SHA-256 | `e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07` |
| Family label | `unknown` |
| File name | `e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07.exe` |
| File type | `dll` |
| First seen | `2026-12-27 02:41:43` |
| Reporter | `Tuxxin` |
| Tags | `dll, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64dda3f31f539fd8e0785a13e5352e28` |
| SHA-1 | `63c9552c833949172a43e1efc4079f4e96a28ba8` |
| SHA-256 | `e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07` |
| SHA3-384 | `ca3ba9b93a342c56f586cc85b75183d672cf1f35cd491c718fc8f90f08bcb588f7f3d37c7f54760c85023304b1ff3643` |
| IMPHASH | `30506472194deff21d9b35abdb69e296` |
| TLSH | `T1B4C6C0A2BF07A2DBD59D12704446CE4BD23C92B48720C8CBD99C767DBE62DC2125ED1E` |
| SSDEEP | `196608:D1BNyCDJpQOeAiktQDI5BcipPS4By9bWVQTm1W3lV:RBp/TtszipPjy9ba1M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_e4502da6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07"
    family = "unknown"
    file_name = "e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07.exe"
    file_type = "dll"
    first_seen = "2026-12-27 02:41:43"
  condition:
    hash.sha256(0, filesize) == "e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07"
}
```

### Sample 77: `baa413e0ff93543b`

| Field | Value |
|---|---|
| SHA-256 | `baa413e0ff93543b0c6acbfd36ec2a66f2820047e0daa8067a0f8e62af673489` |
| Family label | `unknown` |
| File name | `su9wyp.sh` |
| File type | `sh` |
| First seen | `2026-12-27 02:40:07` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c58a600960bcff30d492193946197cfc` |
| SHA-1 | `1dc9e1cc4f2f0176e3355691d9fde5aa13acf111` |
| SHA-256 | `baa413e0ff93543b0c6acbfd36ec2a66f2820047e0daa8067a0f8e62af673489` |
| SHA3-384 | `5203eda6184948bbed97210e1a8cbfd9eb2d79a265c15e016ad17fc0b1d73e37a13c4175b35f3fe97c71ca321f99adad` |
| TLSH | `T109D1BDBFB22AD83A3A5FD83637A099CD8543B4C33C11DD4EB55CA850AF5B941B825734` |
| SSDEEP | `96:5Fin+uKBiqTamLrDCkxwqyWuIRJxQgSPpHnUgGIGBKuedMD1o3lp4AIC5ShpzAoC:rin+uOLSB3BWoMDCzbPSe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_baa413e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "baa413e0ff93543b0c6acbfd36ec2a66f2820047e0daa8067a0f8e62af673489"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-27 02:40:07"
  condition:
    hash.sha256(0, filesize) == "baa413e0ff93543b0c6acbfd36ec2a66f2820047e0daa8067a0f8e62af673489"
}
```

### Sample 78: `be9747c8de7439b2`

| Field | Value |
|---|---|
| SHA-256 | `be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269` |
| Family label | `unknown` |
| File name | `be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269.exe` |
| File type | `exe` |
| First seen | `2026-12-27 02:39:49` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12688285b4e12b81ca0f97ca14e03a68` |
| SHA-1 | `332d5387c9d2ea277dbaba55cb1fc319f129191b` |
| SHA-256 | `be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269` |
| SHA3-384 | `02e1676acc5770ed96aaf0e18c0b1cc1a47d8ca222e2d992aa9d953697c33f436108e29f92b142d86ae5357dab85b5ff` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T12E14D00A7FDED1B4E5BB81789513F202E671159AD349D20F0AA48A9E1C35FB00B47BDE` |
| SSDEEP | `6144:2hgTiTqZbRF2T9i7jB5BxHUqyxkUTblaaV3TtZ:lGTqDgpq+5dr3BZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_be9747c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269"
    family = "unknown"
    file_name = "be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:39:49"
  condition:
    hash.sha256(0, filesize) == "be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269"
}
```

### Sample 79: `c9fdcd0613d03109`

| Field | Value |
|---|---|
| SHA-256 | `c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7` |
| Family label | `Snowlight` |
| File name | `c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:39:41` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `521c4e9d7ca0b862e45cc59bf754046c` |
| SHA-1 | `74eaa867c07b3a40ab7f2c48abf7433ef2113a1e` |
| SHA-256 | `c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7` |
| SHA3-384 | `9d61a68127a09660f7ee441e9bf41be9f5c6db2adb64f8e1a7294b0195056508b066db364b6ce2856b00d6d143890b80` |
| TLSH | `T10A123047A2D0CE3FC8D9573844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6pH5ML09V1J9G8Ymme+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHqZMWT1YmIhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_079_c9fdcd06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7"
    family = "Snowlight"
    file_name = "c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:39:41"
  condition:
    hash.sha256(0, filesize) == "c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7"
}
```

### Sample 80: `978aef72bc8fbbcc`

| Field | Value |
|---|---|
| SHA-256 | `978aef72bc8fbbcc6d71d07543005841bed3fae69ac29ed6f83d5de7b81dc4e2` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-27 02:39:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c81a7b84a9bada652b8922d442ab87c` |
| SHA-1 | `3164ad10fcf6622f6f80eb0016a3866e57380729` |
| SHA-256 | `978aef72bc8fbbcc6d71d07543005841bed3fae69ac29ed6f83d5de7b81dc4e2` |
| SHA3-384 | `022dbe5c6fab6f53a7d6f0f6737a750ac3749c8299cbc95686570f21629009fb0f757565c56d72495181d82ff5ec4803` |
| TLSH | `T188556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS2:SDjxB4m5n8XlaPWi+d+a4TjxQP4A` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_080_978aef72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "978aef72bc8fbbcc6d71d07543005841bed3fae69ac29ed6f83d5de7b81dc4e2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:39:04"
  condition:
    hash.sha256(0, filesize) == "978aef72bc8fbbcc6d71d07543005841bed3fae69ac29ed6f83d5de7b81dc4e2"
}
```

### Sample 81: `ce44d090ac4fea41`

| Field | Value |
|---|---|
| SHA-256 | `ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9` |
| Family label | `Snowlight` |
| File name | `ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:39:00` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1de6b7f5c436653213a4902366ceb1fc` |
| SHA-1 | `85cf973992ffe11d4e6e4fe5347117d9e64ef735` |
| SHA-256 | `ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9` |
| SHA3-384 | `c60091972ca1dcdfbc79f33d26129647289753613a56e79b45914ef72bf3ad3eb058a5b4dc1e321ed0b83ab2118abda6` |
| TLSH | `T190123047A2D0CE3FC8D953384467122472B394BEDF629713064925B53F423E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `192:GqnWWHaZMWT1Ymf1hrsnurfjTr8sbnsl:5WWw1YmN8Oe` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_081_ce44d090
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9"
    family = "Snowlight"
    file_name = "ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:39:00"
  condition:
    hash.sha256(0, filesize) == "ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9"
}
```

### Sample 82: `435462490099f978`

| Field | Value |
|---|---|
| SHA-256 | `435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834` |
| Family label | `Snowlight` |
| File name | `435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:38:56` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e84479bd52a19b0db5aedb71dd7a8a37` |
| SHA-1 | `e1207f6f5c7bdd975c368e93aefa9ac6da60a355` |
| SHA-256 | `435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834` |
| SHA3-384 | `88e18013d75a9d38929e5d55ff64955667ca76e24d2d651cc8e1745c09ac7044cbcda1e10c1235bca8c867437057ee17` |
| TLSH | `T1F9123147A2D0CE3FC8D957384467122472B794BEDF629713064815753F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `192:GqnWWHtDZMWT1YmChrsnurfjTr8sbnsl:5WW51YmC8Oe` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_082_43546249
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834"
    family = "Snowlight"
    file_name = "435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:56"
  condition:
    hash.sha256(0, filesize) == "435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834"
}
```

### Sample 83: `2f7105e0daaa869a`

| Field | Value |
|---|---|
| SHA-256 | `2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d` |
| Family label | `Snowlight` |
| File name | `2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:38:51` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f4b103cfca9695569cf37f211ec2569` |
| SHA-1 | `049b58ed10d3ddab2da201c38dc3f87cc88a7a08` |
| SHA-256 | `2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d` |
| SHA3-384 | `2d654d1d0ba5503cafa3d1b71f26ab7ae8a5a54d1772bcac9056bef60c9d2f8f7f9c93a6d3b866c046c4d873f181a28f` |
| TLSH | `T19BE17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3iJheuhiK5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbyJhAEZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_083_2f7105e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d"
    family = "Snowlight"
    file_name = "2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:51"
  condition:
    hash.sha256(0, filesize) == "2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d"
}
```

### Sample 84: `fe02ebaf85c9c4d8`

| Field | Value |
|---|---|
| SHA-256 | `fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d` |
| Family label | `Snowlight` |
| File name | `fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:38:46` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `090941c4a5b4d3bdcfa5a61e0dd90180` |
| SHA-1 | `4c56bb9e4e1536086a311df4f7732d61ed60e090` |
| SHA-256 | `fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d` |
| SHA3-384 | `dcf3c61df2b693986c4c3c637b58d5893e5507aad2658c81e1c2d8a8a46621bd8a3794c0e1a4e5478279ea02f3dc404f` |
| TLSH | `T14D123047A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6MH5ML09V1J9G8YmV+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH/ZMWT1YmIhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_084_fe02ebaf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d"
    family = "Snowlight"
    file_name = "fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:46"
  condition:
    hash.sha256(0, filesize) == "fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d"
}
```

### Sample 85: `69426c1e56bb78ee`

| Field | Value |
|---|---|
| SHA-256 | `69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684` |
| Family label | `unknown` |
| File name | `69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:38:41` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `662bff57a969d0832a23da6df96441db` |
| SHA-1 | `cdcb9d213a888ee4cb7ee54239dc8835aeeb8557` |
| SHA-256 | `69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684` |
| SHA3-384 | `2ec483594dbcc60ced648bfe8d8b93d0207a994f0906375e98210c2dbfe92e4d6f1cd3323b1a0e683252d88651dedd25` |
| TLSH | `T1F122EC17F3E5DDFFC8AA577409A712703223C836DB428783680C46543FAB29E6EA5A44` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOPtsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxPtsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_69426c1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684"
    family = "unknown"
    file_name = "69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:41"
  condition:
    hash.sha256(0, filesize) == "69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684"
}
```

### Sample 86: `35050723602d9b44`

| Field | Value |
|---|---|
| SHA-256 | `35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc` |
| Family label | `Snowlight` |
| File name | `35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:37:50` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f140649eecc9d353c936aaab3ff4c7d3` |
| SHA-1 | `4b6ee425331b64aeb5555eec1ca0ec7b1a0262f6` |
| SHA-256 | `35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc` |
| SHA3-384 | `9b92e425408acf1d0c53574232ae516aba5ddf03b0a4201ca16dfee79ad8e33e09d3c000c3e8415ae85a2041647efd71` |
| TLSH | `T1C2123047A2D0CE3FC8D953384467122472B794BEDF629723064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8YmUM+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmohrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_086_35050723
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc"
    family = "Snowlight"
    file_name = "35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:37:50"
  condition:
    hash.sha256(0, filesize) == "35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc"
}
```

### Sample 87: `fce67513ff650d39`

| Field | Value |
|---|---|
| SHA-256 | `fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1` |
| Family label | `unknown` |
| File name | `fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1.exe` |
| File type | `exe` |
| First seen | `2026-12-27 02:37:41` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b3f3155595c28da3e78eea9b6597b5c` |
| SHA-1 | `08f8c904c565f85ff9e0bf5f795bac979217a4a3` |
| SHA-256 | `fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1` |
| SHA3-384 | `652f6f3206e05fa58e9b9d345cc3aa415e209a4a31676a9d98fd673585b0aaf9eecd99e2fcb98267487f24acba63d82c` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T116D2B64037FA6218FDFF9F75297242514AB6FE939C39DA4E1C9010991DB6F808A50B73` |
| SSDEEP | `384:qSXZVzgMXfvpJGepci0kWXg5y0Ud8k3ioA0qIKrYOzvFq68zQKyHzKCW3qwp2Htm:qSBXnpgrYRUaEtDo8gHzKCW3qPBd0` |
| ICON-DHASH | `443055d4d4cc7180` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_fce67513
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1"
    family = "unknown"
    file_name = "fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:37:41"
  condition:
    hash.sha256(0, filesize) == "fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1"
}
```

### Sample 88: `e555fc54980b4ba0`

| Field | Value |
|---|---|
| SHA-256 | `e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634` |
| Family label | `unknown` |
| File name | `e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634.exe` |
| File type | `exe` |
| First seen | `2026-12-27 02:37:09` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c31d4459f83585ff7afd6eb633752d95` |
| SHA-1 | `abcd1b2cd12c5f0e2277c3ab7397ea663be3497f` |
| SHA-256 | `e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634` |
| SHA3-384 | `f32f05617b899e3c2e1c4e23f3eb2a259fbb2ce9fa44eb6d62926a1177f247f6683b09d8153edeeb7096ef6fcc2aebed` |
| IMPHASH | `3d30364792f45eb62f1662f580937388` |
| TLSH | `T1027523685FB31DFDC12CC53481BB6FBB1C71BE96449890EB1392E1636E25F51E62B028` |
| SSDEEP | `24576:3U+yYLCxH5NIdXxq+3QJu8juZ7GsES3UsVgAMrnrApD6dsuDlrdgD:3U+vQTIPNpp8B` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_e555fc54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634"
    family = "unknown"
    file_name = "e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:37:09"
  condition:
    hash.sha256(0, filesize) == "e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634"
}
```

### Sample 89: `44cc484488eea35c`

| Field | Value |
|---|---|
| SHA-256 | `44cc484488eea35cba0755e27d53dae72214005077c582888cb22c169d600f22` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-27 02:37:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `722d46b9114295662045821379c979c8` |
| SHA-1 | `295133e0d37cbf1f83d5c168be59b5df02c70cbd` |
| SHA-256 | `44cc484488eea35cba0755e27d53dae72214005077c582888cb22c169d600f22` |
| SHA3-384 | `f38b208214f14e1b1d201be26292252f79bf926ff947f8cc6b1c408551244e3b7ca516ec927c2f0f92cd3cfee43428a0` |
| TLSH | `T18B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSj:SDjxB4m5n8XlaPWi+d+a4TjxQP49` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_089_44cc4844
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44cc484488eea35cba0755e27d53dae72214005077c582888cb22c169d600f22"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:37:05"
  condition:
    hash.sha256(0, filesize) == "44cc484488eea35cba0755e27d53dae72214005077c582888cb22c169d600f22"
}
```

### Sample 90: `9cf09bb043323688`

| Field | Value |
|---|---|
| SHA-256 | `9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301` |
| Family label | `unknown` |
| File name | `9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:37:04` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62a3c12f48e7726be7d28af224ba59d2` |
| SHA-1 | `3cd76244243412500094dc6c2dcdc159270cfacf` |
| SHA-256 | `9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301` |
| SHA3-384 | `c7de5d77547fb2ffdc4a616498c2866a1099ab1a5edbabb81ce3fc276a1eb92191ee75934fe0f50b93e142842fc336ef` |
| TLSH | `T19922EC17F3E5DDFFC8AA577409A712703223C836DB428783680C46547FAB29E6EA5744` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOatsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxatsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_9cf09bb0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301"
    family = "unknown"
    file_name = "9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:37:04"
  condition:
    hash.sha256(0, filesize) == "9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301"
}
```

### Sample 91: `6de186b5b0eb62c8`

| Field | Value |
|---|---|
| SHA-256 | `6de186b5b0eb62c88315ba971cab21adfb98f914d3e2a6963f5f4e7d8dda8ad1` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-27 02:34:58` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b18680a5c051bdddac428f83b7bf287c` |
| SHA-1 | `76e10399584454a4e754f34100842af1ac1d13d4` |
| SHA-256 | `6de186b5b0eb62c88315ba971cab21adfb98f914d3e2a6963f5f4e7d8dda8ad1` |
| SHA3-384 | `1a44a320a5bb276c5a962b66eea57524925c5ee473f26e811da13874fbe91cce21e02b2bdfd6eb19dcb8c559d1f92862` |
| TLSH | `T11CE09BFE7C388825714EAA7DF68904D59D43453F5D61225592F20D16643D139623823D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPeX1KnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7Xg4lJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_6de186b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6de186b5b0eb62c88315ba971cab21adfb98f914d3e2a6963f5f4e7d8dda8ad1"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 02:34:58"
  condition:
    hash.sha256(0, filesize) == "6de186b5b0eb62c88315ba971cab21adfb98f914d3e2a6963f5f4e7d8dda8ad1"
}
```

### Sample 92: `b0416f54c71c9bea`

| Field | Value |
|---|---|
| SHA-256 | `b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b` |
| Family label | `Snowlight` |
| File name | `b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:34:54` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1321d682034a8645bfc066938ffaa20c` |
| SHA-1 | `f5a523f87262084950750cc14bc7b4a04dff5345` |
| SHA-256 | `b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b` |
| SHA3-384 | `5e71dba5c167caf9e8b55be74642cb4b17488d44d39c6ccb0a701aab997c286f23b66259df1ab5167f0068bf76403388` |
| TLSH | `T1C8E17117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3TJheuhiB5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbDJhAfZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_092_b0416f54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b"
    family = "Snowlight"
    file_name = "b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:54"
  condition:
    hash.sha256(0, filesize) == "b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b"
}
```

### Sample 93: `e1edba44ae5e6c8e`

| Field | Value |
|---|---|
| SHA-256 | `e1edba44ae5e6c8e0bdd2d35ec0c48fe2d0c100b182610e319408fd69b968c41` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `elf` |
| First seen | `2026-12-27 02:34:50` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1cb81e27f3b2e13f68c0ee1c86850a9` |
| SHA-1 | `6bdbda13fbe94e6415ce46fd6a09b95a63407bd0` |
| SHA-256 | `e1edba44ae5e6c8e0bdd2d35ec0c48fe2d0c100b182610e319408fd69b968c41` |
| SHA3-384 | `ee8a12c1f3ddbceb9b6a32bb6dbf4b8411b5b00f94b12ef3332a6a7aba1dc8d8e35b3f8c49d4fa85403c8a004be260ae` |
| TLSH | `T15AA65A57ECA514E8C0AEC1318A629113BB727C495B3163D72BA4F7342F73BD0AAB9744` |
| TELFHASH | `t1cf5266714abd35b5b2a6d910b3a2b4f495372ca562f934f11063e984ffc1e801ca6c7b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:GFBMcft5xBuJkz69WqzNRGtqnn1unDs24bet0/IcEF:cX/IkzkXQYCF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_e1edba44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1edba44ae5e6c8e0bdd2d35ec0c48fe2d0c100b182610e319408fd69b968c41"
    family = "unknown"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:50"
  condition:
    hash.sha256(0, filesize) == "e1edba44ae5e6c8e0bdd2d35ec0c48fe2d0c100b182610e319408fd69b968c41"
}
```

### Sample 94: `e7487987e73322d4`

| Field | Value |
|---|---|
| SHA-256 | `e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157` |
| Family label | `Snowlight` |
| File name | `e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:34:50` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `480ee875f7294700d661e0c642f2ca79` |
| SHA-1 | `75c2e46115814ce775dd2713fc5b3e804d63a77b` |
| SHA-256 | `e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157` |
| SHA3-384 | `0750b7c19c6dccb3dbcfbd5f97e02a9a9308117124ecb54d3fdef33f7550aafbd8a034a7ab2dc274028ecf1f8a889209` |
| TLSH | `T16D122F47A2D0CE3FC8D9533844A7122472B794BADF629713064815B53E427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8YmH+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH5ZMWT1YmehrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_094_e7487987
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157"
    family = "Snowlight"
    file_name = "e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:50"
  condition:
    hash.sha256(0, filesize) == "e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157"
}
```

### Sample 95: `7628e1e670ee691b`

| Field | Value |
|---|---|
| SHA-256 | `7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05` |
| Family label | `Snowlight` |
| File name | `7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:34:45` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10243d655890950e47acc0cec9e84f00` |
| SHA-1 | `3f5c783807b4c4bd262fd5c3ac4a538c8f82380f` |
| SHA-256 | `7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05` |
| SHA3-384 | `9ceae04c121866aae938b44a3ba6819b3d90d6d36c9d3e73d9cdb33e00a4aeba77cb518ed5f2ff2bd6f6ad3021883ce6` |
| TLSH | `T132124047A2D0CE3FC8D953384467122472B394BEDF629723064815B63F423E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6DH5ML09V1J9G8Yma+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHkZMWT1YmnhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_095_7628e1e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05"
    family = "Snowlight"
    file_name = "7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:45"
  condition:
    hash.sha256(0, filesize) == "7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05"
}
```

### Sample 96: `fc945186386767d3`

| Field | Value |
|---|---|
| SHA-256 | `fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed` |
| Family label | `Snowlight` |
| File name | `fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:34:39` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8bcd05c07ba6047342fb47811b9cbca` |
| SHA-1 | `c8b16b4c85d0309aa47626ccc7cb1ff6276000ac` |
| SHA-256 | `fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed` |
| SHA3-384 | `2424d1638fdfbf06b4875aea8103be24008562f50db480e6add9f098bdf6fb06c9aaa55cc553b320f74340c4f6fcf691` |
| TLSH | `T1C0123047A2D0CE3FC8D953384467122472B794BEDF629723064915B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `192:GqnWWHUZMWT1YmCRhrsnurfjTr8sbnsl:5WWm1YmCR8Oe` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_096_fc945186
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed"
    family = "Snowlight"
    file_name = "fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:39"
  condition:
    hash.sha256(0, filesize) == "fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed"
}
```

### Sample 97: `1cd1f8aa09d62771`

| Field | Value |
|---|---|
| SHA-256 | `1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66` |
| Family label | `unknown` |
| File name | `1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66.exe` |
| File type | `exe` |
| First seen | `2026-12-27 02:33:55` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d8642b8b6dbaa658821921a713fac70` |
| SHA-1 | `75254f3599a1e0316e4cfee3556218aed877e7aa` |
| SHA-256 | `1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66` |
| SHA3-384 | `a9b4a6a451ce37d34f4998e6072caae98086d5eb07f92ab7ac5909a9fcfddde76debf8ac23abdd771747364831389078` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C654226A5E7801D1D016ABB28604CB5F127A7A3E0B296F2C34075B6F5807FFD8909E77` |
| SSDEEP | `6144:uuFze/B0CsMO308cIb73rqvC9atx59MHfRhfbLFH/bc8p8AEGr:e/B6Mm0M3V9kx5CHJhzL9Q` |
| ICON-DHASH | `b2d9d85cecdcf133` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_1cd1f8aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66"
    family = "unknown"
    file_name = "1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:33:55"
  condition:
    hash.sha256(0, filesize) == "1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66"
}
```

### Sample 98: `a96406dad850e1d2`

| Field | Value |
|---|---|
| SHA-256 | `a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56` |
| Family label | `Snowlight` |
| File name | `a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:33:47` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9e05b9b3c1623774be23b24c7d5e3c6` |
| SHA-1 | `032aa68dbb74e1329333b04921d0d765197ce0fe` |
| SHA-256 | `a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56` |
| SHA3-384 | `bdb7e6c55b4d2a8008e534716dd9b05c2fdff043999e08775b40cf638e4956b47b15e0f8b3b0441532d981b2089f9940` |
| TLSH | `T11BE17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3xMJheuhiv5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbhMJhABZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_098_a96406da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56"
    family = "Snowlight"
    file_name = "a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:33:47"
  condition:
    hash.sha256(0, filesize) == "a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56"
}
```

### Sample 99: `851067e36ca53d32`

| Field | Value |
|---|---|
| SHA-256 | `851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f` |
| Family label | `unknown` |
| File name | `851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:33:42` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0782d1c6eddea2021d27bc0bdadc03c` |
| SHA-1 | `aa752c0eacfde54495c912e3b5e18f64a3dce671` |
| SHA-256 | `851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f` |
| SHA3-384 | `f2f2f3d69b39d7fe16c8ae848d89975524437ddfbd611493f60b447bdf6a1ad989b88352a80588255f732805fc48ef24` |
| TLSH | `T11822DC17F3E5DDFFC8AA577409A712703223C836DB428783680C46547FAB29E6EA5A44` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOS9rtsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxAtsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_851067e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f"
    family = "unknown"
    file_name = "851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:33:42"
  condition:
    hash.sha256(0, filesize) == "851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f"
}
```

### Sample 100: `ecf3458d3033c19c`

| Field | Value |
|---|---|
| SHA-256 | `ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085` |
| Family label | `Snowlight` |
| File name | `ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085.elf` |
| File type | `elf` |
| First seen | `2026-12-27 02:33:37` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a68a0b6759067ce0e44f64693747fbef` |
| SHA-1 | `ae8c8672ea3cb7a4396bef6d2975a7100445c679` |
| SHA-256 | `ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085` |
| SHA3-384 | `85a540f20e6d09f5c1054a93d63636238b7241865ee9d5906e341c69f3227ade62a852f3f95547f961ae29b4f4921b5f` |
| TLSH | `T130123047A2D0CE3FC8D9533844A7122472B794BEDF629713064855B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6pH5ML09V1J9G8Ym5e+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHqZMWT1Ym9hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_100_ecf3458d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085"
    family = "Snowlight"
    file_name = "ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:33:37"
  condition:
    hash.sha256(0, filesize) == "ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085"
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
 * Generated: 2026-12-27T05:58:51.410473+00:00
 */

rule MalwareBazaar_unknown_001_21e898a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580"
    family = "unknown"
    file_name = "21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580"
    file_type = "elf"
    first_seen = "2026-12-27 05:58:35"
  condition:
    hash.sha256(0, filesize) == "21e898a6a292b6121e5b3320ba7ebeb856b45b94ac8f697269f8a0dd3925a580"
}

rule MalwareBazaar_Mirai_002_ba88a78b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3"
    family = "Mirai"
    file_name = "ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3"
    file_type = "elf"
    first_seen = "2026-12-27 05:54:33"
  condition:
    hash.sha256(0, filesize) == "ba88a78be68a2ea8fda1269e76dcf996ade5af926a0098021f592937bfcb79d3"
}

rule MalwareBazaar_unknown_003_2b6bbf41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9"
    family = "unknown"
    file_name = "2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9.apk"
    file_type = "apk"
    first_seen = "2026-12-27 05:37:46"
  condition:
    hash.sha256(0, filesize) == "2b6bbf41412c32ddf81e861ff1f335f638626e057a1fcddbc18eb59bff0b7be9"
}

rule MalwareBazaar_unknown_004_144c1de6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a"
    family = "unknown"
    file_name = "144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a.apk"
    file_type = "apk"
    first_seen = "2026-12-27 05:37:03"
  condition:
    hash.sha256(0, filesize) == "144c1de676b64f58c75642726e15a159329588a732e353cdf4868a02ddb1786a"
}

rule MalwareBazaar_unknown_005_7826440e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7826440e1640dd004f4da0743b37a1173e4ce0d6ef6b373997c2aade86990412"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 05:33:15"
  condition:
    hash.sha256(0, filesize) == "7826440e1640dd004f4da0743b37a1173e4ce0d6ef6b373997c2aade86990412"
}

rule MalwareBazaar_unknown_006_ecde6201
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ecde6201b11e88456c3e8fc4fe0796b91174d0d0433102799b26da92ab375f9f"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 05:33:07"
  condition:
    hash.sha256(0, filesize) == "ecde6201b11e88456c3e8fc4fe0796b91174d0d0433102799b26da92ab375f9f"
}

rule MalwareBazaar_Hajime_007_0a70f7d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6"
    family = "Hajime"
    file_name = "0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6"
    file_type = "elf"
    first_seen = "2026-12-27 05:27:48"
  condition:
    hash.sha256(0, filesize) == "0a70f7d0923b7fd1dfe0cbd261e7382812c5ae494a285b2f0b64caba67ea01a6"
}

rule MalwareBazaar_unknown_008_64f920ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64f920ce89a499ae42bf23b605568036cc8b1ea66f3f4b5d73b1e0b824aad813"
    family = "unknown"
    file_name = "macho_64f920ce89a4.bin"
    file_type = "macho"
    first_seen = "2026-12-27 05:26:30"
  condition:
    hash.sha256(0, filesize) == "64f920ce89a499ae42bf23b605568036cc8b1ea66f3f4b5d73b1e0b824aad813"
}

rule MalwareBazaar_unknown_009_1d20df2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d20df2c4377c558c7f77e8eb326b924e57c0e71db5219ec1f0acb78725f6a0e"
    family = "unknown"
    file_name = "lab-window.js"
    file_type = "js"
    first_seen = "2026-12-27 05:17:30"
  condition:
    hash.sha256(0, filesize) == "1d20df2c4377c558c7f77e8eb326b924e57c0e71db5219ec1f0acb78725f6a0e"
}

rule MalwareBazaar_unknown_010_4247afc4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350"
    family = "unknown"
    file_name = "4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350.apk"
    file_type = "apk"
    first_seen = "2026-12-27 05:15:51"
  condition:
    hash.sha256(0, filesize) == "4247afc44ff1c70271802776e43037dce902223040fc2373b3b08cdf2b7d7350"
}

rule MalwareBazaar_unknown_011_364b6027
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "364b60278448d28a04656d0ab0e5fdd5afbdabd9f014c958df5a4a09bbad6ee6"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 05:12:42"
  condition:
    hash.sha256(0, filesize) == "364b60278448d28a04656d0ab0e5fdd5afbdabd9f014c958df5a4a09bbad6ee6"
}

rule MalwareBazaar_Prometei_012_e0108905
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e01089052e1ef9a3840e9407b108c12b16319f68f357e48a82685f65fd0c9189"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 05:00:05"
  condition:
    hash.sha256(0, filesize) == "e01089052e1ef9a3840e9407b108c12b16319f68f357e48a82685f65fd0c9189"
}

rule MalwareBazaar_unknown_013_7b3bb6b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac"
    family = "unknown"
    file_name = "7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac.apk"
    file_type = "apk"
    first_seen = "2026-12-27 04:54:30"
  condition:
    hash.sha256(0, filesize) == "7b3bb6b4adc9c89af7c1caa2d5f7a3620dfdea6448d7d2402bef974d3a57feac"
}

rule MalwareBazaar_unknown_014_42b34823
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42b34823ad5d3a725f76de61a512a966e5da1cbca6aef904674889bcb9718f08"
    family = "unknown"
    file_name = "mal.ps1"
    file_type = "ps1"
    first_seen = "2026-12-27 04:53:18"
  condition:
    hash.sha256(0, filesize) == "42b34823ad5d3a725f76de61a512a966e5da1cbca6aef904674889bcb9718f08"
}

rule MalwareBazaar_Mirai_015_35022d00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e"
    family = "Mirai"
    file_name = "powerpc"
    file_type = "elf"
    first_seen = "2026-12-27 04:41:04"
  condition:
    hash.sha256(0, filesize) == "35022d00dec6c8902139c37bb990142dbd807effa6cc55e83fcdc2c462159a4e"
}

rule MalwareBazaar_VShell_016_aff2837f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a"
    family = "VShell"
    file_name = "01db3192ef7534ab3bd7bac37660cc6d.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:34"
  condition:
    hash.sha256(0, filesize) == "aff2837f4fd05c9f0ab5f1e2d2d0e19730004cda61cb1bf084c16d5bdc889b6a"
}

rule MalwareBazaar_Amadey_017_517144b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357"
    family = "Amadey"
    file_name = "C4595BCEE10E4EB0F7FFB0C94BE2407A.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:28"
  condition:
    hash.sha256(0, filesize) == "517144b0ddb308d799d4457e5ee86068ab59643445f947be6636d569a5c7a357"
}

rule MalwareBazaar_Meterpreter_018_e0d08b22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec"
    family = "Meterpreter"
    file_name = "p.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:23"
  condition:
    hash.sha256(0, filesize) == "e0d08b2232e062c4f3bfaf4be1579acc2a7d9ced2a760dd4b7bec4379a949cec"
}

rule MalwareBazaar_Meterpreter_019_f10bdf25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485"
    family = "Meterpreter"
    file_name = "winx86mt4444.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:19"
  condition:
    hash.sha256(0, filesize) == "f10bdf25639de7d35b21b3ec60097f9086cf616d5e1582a2798f9ba91a90f485"
}

rule MalwareBazaar_Meterpreter_020_7d87f986
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d87f98646f963b6e03a9254ce384f93dda911175bd933d99144ee4bbe186717"
    family = "Meterpreter"
    file_name = "winx64mt4444.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:14"
  condition:
    hash.sha256(0, filesize) == "7d87f98646f963b6e03a9254ce384f93dda911175bd933d99144ee4bbe186717"
}

rule MalwareBazaar_njrat_021_e036bd67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef"
    family = "njrat"
    file_name = "D9B7FC653E0223EEA93C5DFEEAC123C0.exe"
    file_type = "exe"
    first_seen = "2026-12-27 04:40:08"
  condition:
    hash.sha256(0, filesize) == "e036bd674f7d58645fc68097bad2bebb1f7ec91630003e0a0ce301e3684844ef"
}

rule MalwareBazaar_unknown_022_7aa3e6e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 04:27:05"
  condition:
    hash.sha256(0, filesize) == "7aa3e6e88b8910b3bc09f8a9479d1615f43a69454dcc9c7c3578dc37b879e35f"
}

rule MalwareBazaar_unknown_023_a5c04bf4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb"
    family = "unknown"
    file_name = "a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb.apk"
    file_type = "apk"
    first_seen = "2026-12-27 04:22:42"
  condition:
    hash.sha256(0, filesize) == "a5c04bf43a69342c3893fcb945e6f5510223ea9a4876d8ec9a112ed2fb3b0edb"
}

rule MalwareBazaar_Mirai_024_f70ed107
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124"
    family = "Mirai"
    file_name = "f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124"
    file_type = "elf"
    first_seen = "2026-12-27 04:22:08"
  condition:
    hash.sha256(0, filesize) == "f70ed10756c4240359868c65b25a6cdf598c7fb6e3197a431fb6cbcacd562124"
}

rule MalwareBazaar_unknown_025_dce5f3c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dce5f3c415bc3b2b90f2e31498c495e6b1d4312b6eb3c2c583202628d2cd7bcd"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 04:21:58"
  condition:
    hash.sha256(0, filesize) == "dce5f3c415bc3b2b90f2e31498c495e6b1d4312b6eb3c2c583202628d2cd7bcd"
}

rule MalwareBazaar_unknown_026_07918cf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07918cf7691672b0afbef46f8c27bdfaa0b75ecb95157a976297ff070e3c5811"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 04:21:49"
  condition:
    hash.sha256(0, filesize) == "07918cf7691672b0afbef46f8c27bdfaa0b75ecb95157a976297ff070e3c5811"
}

rule MalwareBazaar_unknown_027_6269b404
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6269b4044c679dd265ee19d6d166a0e6b9680dbbc0f634340742fbe017133cf8"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 04:21:42"
  condition:
    hash.sha256(0, filesize) == "6269b4044c679dd265ee19d6d166a0e6b9680dbbc0f634340742fbe017133cf8"
}

rule MalwareBazaar_Mirai_028_82a0e31b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc"
    family = "Mirai"
    file_name = "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc.elf"
    file_type = "elf"
    first_seen = "2026-12-27 04:18:36"
  condition:
    hash.sha256(0, filesize) == "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc"
}

rule MalwareBazaar_Mirai_029_0a751760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f"
    family = "Mirai"
    file_name = "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f.elf"
    file_type = "elf"
    first_seen = "2026-12-27 04:17:04"
  condition:
    hash.sha256(0, filesize) == "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f"
}

rule MalwareBazaar_Mirai_030_e780bef8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c"
    family = "Mirai"
    file_name = "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c.elf"
    file_type = "elf"
    first_seen = "2026-12-27 04:16:55"
  condition:
    hash.sha256(0, filesize) == "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c"
}

rule MalwareBazaar_unknown_031_a8f06f54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37"
    family = "unknown"
    file_name = "a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37"
    file_type = "elf"
    first_seen = "2026-12-27 04:13:25"
  condition:
    hash.sha256(0, filesize) == "a8f06f54c1550c0204d1b38fa10098d450178d0fe74a3c119f0d583f404fda37"
}

rule MalwareBazaar_unknown_032_58497e69
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23"
    family = "unknown"
    file_name = "58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23"
    file_type = "elf"
    first_seen = "2026-12-27 04:04:12"
  condition:
    hash.sha256(0, filesize) == "58497e69b28be36aac9f1d9ac4724159f8d034038261b0f0f3d410d2d4a65e23"
}

rule MalwareBazaar_unknown_033_c5c93837
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4"
    family = "unknown"
    file_name = "c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4"
    file_type = "elf"
    first_seen = "2026-12-27 03:59:02"
  condition:
    hash.sha256(0, filesize) == "c5c93837edd504ab41c0b05da0710ca9c1e968a30b735de48bbba96356bc09b4"
}

rule MalwareBazaar_CoinMiner_034_93c071da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05"
    family = "CoinMiner"
    file_name = "93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05"
    file_type = "exe"
    first_seen = "2026-12-27 03:58:13"
  condition:
    hash.sha256(0, filesize) == "93c071da49e7746f0ba72472f0f51c642b70ba76fb52d1de21f3822a76d05c05"
}

rule MalwareBazaar_unknown_035_c684ab88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf"
    family = "unknown"
    file_name = "c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf"
    file_type = "elf"
    first_seen = "2026-12-27 03:58:07"
  condition:
    hash.sha256(0, filesize) == "c684ab8837ac89f12faa98368a373054f96305f7fd5b8c5dd16bf5c0d029cebf"
}

rule MalwareBazaar_unknown_036_9b572d77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c"
    family = "unknown"
    file_name = "9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c"
    file_type = "elf"
    first_seen = "2026-12-27 03:53:50"
  condition:
    hash.sha256(0, filesize) == "9b572d77f3c3783c873a854817266e0f454068f07b7d47d1da3c8ccad03bf84c"
}

rule MalwareBazaar_Mirai_037_e12c0a4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1"
    family = "Mirai"
    file_name = "e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1"
    file_type = "elf"
    first_seen = "2026-12-27 03:52:05"
  condition:
    hash.sha256(0, filesize) == "e12c0a4ce676e2d81b507080e35f30b171a4d2f2c34d597d3d6c6ff1809d47c1"
}

rule MalwareBazaar_Mirai_038_4e4977f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2"
    family = "Mirai"
    file_name = "4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:41"
  condition:
    hash.sha256(0, filesize) == "4e4977f4d4f1a1ddecf03342a5ad3d7ef266c31d573cb2ca15c2b28ac95882e2"
}

rule MalwareBazaar_Mirai_039_47802d66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313"
    family = "Mirai"
    file_name = "47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:34"
  condition:
    hash.sha256(0, filesize) == "47802d665b08e1b6ece6f0ec821818df8a77aa061bf8a2715e70315b87f99313"
}

rule MalwareBazaar_Mirai_040_376378a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052"
    family = "Mirai"
    file_name = "376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:27"
  condition:
    hash.sha256(0, filesize) == "376378a4379efa02dbbacadb2d46b572b25d566e1c6d0b3ce2addf75eba14052"
}

rule MalwareBazaar_Mirai_041_bfd93dbb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000"
    family = "Mirai"
    file_name = "bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000"
    file_type = "elf"
    first_seen = "2026-12-27 03:51:10"
  condition:
    hash.sha256(0, filesize) == "bfd93dbb8387e254733720df73fea87fde307db1dd432b24dcf757795db14000"
}

rule MalwareBazaar_unknown_042_d2ac3640
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2ac3640afefe489ffb3133bb75783e9d2747ada299fe6a9c125372c4068bae9"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:56"
  condition:
    hash.sha256(0, filesize) == "d2ac3640afefe489ffb3133bb75783e9d2747ada299fe6a9c125372c4068bae9"
}

rule MalwareBazaar_unknown_043_3cf4f032
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3cf4f032fd9869ad695de783c9dc05cfd6a8676730d0b43801ef994b550f0f3f"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:48"
  condition:
    hash.sha256(0, filesize) == "3cf4f032fd9869ad695de783c9dc05cfd6a8676730d0b43801ef994b550f0f3f"
}

rule MalwareBazaar_unknown_044_8da6b1ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8da6b1ecd488a2c4df528cd9aae82a8b75793c2a36da0d454e24dc21643d5013"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:41"
  condition:
    hash.sha256(0, filesize) == "8da6b1ecd488a2c4df528cd9aae82a8b75793c2a36da0d454e24dc21643d5013"
}

rule MalwareBazaar_unknown_045_800c0948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "800c0948091a4a1951d343af03d50af1cdd70bce79746b66210274a3f786abde"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:33"
  condition:
    hash.sha256(0, filesize) == "800c0948091a4a1951d343af03d50af1cdd70bce79746b66210274a3f786abde"
}

rule MalwareBazaar_unknown_046_42ca4674
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42ca467431deee06fd11c6b7be69e4d48feab7b6e52340a17f582361544750b8"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 03:50:25"
  condition:
    hash.sha256(0, filesize) == "42ca467431deee06fd11c6b7be69e4d48feab7b6e52340a17f582361544750b8"
}

rule MalwareBazaar_unknown_047_ac56b0a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072"
    family = "unknown"
    file_name = "ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:46:52"
  condition:
    hash.sha256(0, filesize) == "ac56b0a885041111674c0068f8bc90369754666013d7a55a253dd5edc855c072"
}

rule MalwareBazaar_unknown_048_d604ba03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8"
    family = "unknown"
    file_name = "d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:41:56"
  condition:
    hash.sha256(0, filesize) == "d604ba039f4dd523ff773347800a2321bc0f9bd37bea908aef374d10d3836fe8"
}

rule MalwareBazaar_unknown_049_c4af5652
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad"
    family = "unknown"
    file_name = "c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad"
    file_type = "elf"
    first_seen = "2026-12-27 03:41:07"
  condition:
    hash.sha256(0, filesize) == "c4af56522a1f0338764738ab62b184c787bb0282dd5bec12c4ddfef367b503ad"
}

rule MalwareBazaar_unknown_050_ce4acee6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce4acee6666745fc1029ca0acb79842dff9bfa5dbcc6714d5c06b5006c2a9195"
    family = "unknown"
    file_name = "yoi-cinema.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:37:54"
  condition:
    hash.sha256(0, filesize) == "ce4acee6666745fc1029ca0acb79842dff9bfa5dbcc6714d5c06b5006c2a9195"
}

rule MalwareBazaar_unknown_051_1c649195
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c"
    family = "unknown"
    file_name = "1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c"
    file_type = "elf"
    first_seen = "2026-12-27 03:35:59"
  condition:
    hash.sha256(0, filesize) == "1c64919590540af1e039fa21af49f4d31c79d2a6a8c93f334af4401360c6921c"
}

rule MalwareBazaar_SalatStealer_052_fe289248
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe289248a97423c14a3a05777202586c85d621a8c241d65d7107a2dcf11f739a"
    family = "SalatStealer"
    file_name = "MoonShaders.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:30:46"
  condition:
    hash.sha256(0, filesize) == "fe289248a97423c14a3a05777202586c85d621a8c241d65d7107a2dcf11f739a"
}

rule MalwareBazaar_unknown_053_434f1dbd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be"
    family = "unknown"
    file_name = "434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be"
    file_type = "elf"
    first_seen = "2026-12-27 03:23:26"
  condition:
    hash.sha256(0, filesize) == "434f1dbdefba45fba4981e03698e8600eb4e54daf98e4671d82657ed843a79be"
}

rule MalwareBazaar_unknown_054_591b3a21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6"
    family = "unknown"
    file_name = "591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:22:05"
  condition:
    hash.sha256(0, filesize) == "591b3a21efc3f78f4fb01d372afe888d995ec704215d50e1a9416984cc4ac4f6"
}

rule MalwareBazaar_Mirai_055_a572834c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53"
    family = "Mirai"
    file_name = "a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53"
    file_type = "elf"
    first_seen = "2026-12-27 03:20:20"
  condition:
    hash.sha256(0, filesize) == "a572834c1922f61daaced4d742207852ddec92b2834e0fb1d3d8ddfb6e934e53"
}

rule MalwareBazaar_unknown_056_ab4ab30c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab4ab30c762316a14855f08be487ad33141a298be3a026f4c8c682a88542eaaf"
    family = "unknown"
    file_name = "0a7517602185d3980d64dee62558d19a5a8294e3a85f863a45d7372e7963756f.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:16:32"
  condition:
    hash.sha256(0, filesize) == "ab4ab30c762316a14855f08be487ad33141a298be3a026f4c8c682a88542eaaf"
}

rule MalwareBazaar_unknown_057_e06f820b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e06f820b02dd8ba41c3e5f72d6745c3807a903c6f0427795e040ead7d0b09928"
    family = "unknown"
    file_name = "82a0e31b07c1c29ff41b7eeaa8501aef1e977190969e26fcf335653b6d3847cc.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:16:27"
  condition:
    hash.sha256(0, filesize) == "e06f820b02dd8ba41c3e5f72d6745c3807a903c6f0427795e040ead7d0b09928"
}

rule MalwareBazaar_unknown_058_301bec5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "301bec5a6870221c6cecfb85b38a4510d3c14498ccea22f5805558a52363f474"
    family = "unknown"
    file_name = "e780bef80fd31e8353b97d20b74410743e1fcdb88c6ee5e4d933f18d7161413c.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:15:27"
  condition:
    hash.sha256(0, filesize) == "301bec5a6870221c6cecfb85b38a4510d3c14498ccea22f5805558a52363f474"
}

rule MalwareBazaar_unknown_059_673fe5e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "673fe5e232b8492dc9855995f911add94ea0b4ef60085e8fb56b148ee790c0d2"
    family = "unknown"
    file_name = "ShellSupportBCA2.dll"
    file_type = "exe"
    first_seen = "2026-12-27 03:10:41"
  condition:
    hash.sha256(0, filesize) == "673fe5e232b8492dc9855995f911add94ea0b4ef60085e8fb56b148ee790c0d2"
}

rule MalwareBazaar_unknown_060_8540c117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8540c117bf6cf1524c91664934ea6160b5b66ef32c5ebab27df04fa2840d0f26"
    family = "unknown"
    file_name = "Multi_Roblox.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:10:40"
  condition:
    hash.sha256(0, filesize) == "8540c117bf6cf1524c91664934ea6160b5b66ef32c5ebab27df04fa2840d0f26"
}

rule MalwareBazaar_unknown_061_0455d7ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0455d7efa368fb6982cdb569cc9bacd512a22564746f0c45b1e3c7c9691c81a7"
    family = "unknown"
    file_name = "Game_Copier.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:10:35"
  condition:
    hash.sha256(0, filesize) == "0455d7efa368fb6982cdb569cc9bacd512a22564746f0c45b1e3c7c9691c81a7"
}

rule MalwareBazaar_unknown_062_dcd2a0ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcd2a0aeb9753137f0a6599ef45f92f2fbdfd1a7f7299ce863082d44777ca4d1"
    family = "unknown"
    file_name = "OfficeSync446C.dat"
    file_type = "dll"
    first_seen = "2026-12-27 03:10:30"
  condition:
    hash.sha256(0, filesize) == "dcd2a0aeb9753137f0a6599ef45f92f2fbdfd1a7f7299ce863082d44777ca4d1"
}

rule MalwareBazaar_unknown_063_aa6e1603
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa6e16031ab398ab3180ab43844de7a8bd7343adef009a2f8259d0fdb8533770"
    family = "unknown"
    file_name = "Roblox_Shaders.zip"
    file_type = "zip"
    first_seen = "2026-12-27 03:10:29"
  condition:
    hash.sha256(0, filesize) == "aa6e16031ab398ab3180ab43844de7a8bd7343adef009a2f8259d0fdb8533770"
}

rule MalwareBazaar_unknown_064_c4d08fd4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d08fd4b71e74743fc759d34f07e7c695c7c75a78e4d11b7c204a3acde522eb"
    family = "unknown"
    file_name = "VantaRat.exe"
    file_type = "exe"
    first_seen = "2026-12-27 03:10:18"
  condition:
    hash.sha256(0, filesize) == "c4d08fd4b71e74743fc759d34f07e7c695c7c75a78e4d11b7c204a3acde522eb"
}

rule MalwareBazaar_unknown_065_58795603
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8"
    family = "unknown"
    file_name = "58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:10:05"
  condition:
    hash.sha256(0, filesize) == "58795603e49ab34b95f8d85d68b4335c88689a77680ad8541b02df7e27602bb8"
}

rule MalwareBazaar_unknown_066_9aff606f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9aff606f6dbb72c6b899fe7cf2b84e99b4a3d58df939862a8918f98191cd086e"
    family = "unknown"
    file_name = "payload.bat"
    file_type = "bat"
    first_seen = "2026-12-27 03:09:58"
  condition:
    hash.sha256(0, filesize) == "9aff606f6dbb72c6b899fe7cf2b84e99b4a3d58df939862a8918f98191cd086e"
}

rule MalwareBazaar_unknown_067_275e0642
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694"
    family = "unknown"
    file_name = "275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:09:30"
  condition:
    hash.sha256(0, filesize) == "275e0642d6dc985937e64f73fbf19fab9ca6b63a226cc3ee7259b45abb36d694"
}

rule MalwareBazaar_unknown_068_1230e2cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02"
    family = "unknown"
    file_name = "1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02.apk"
    file_type = "apk"
    first_seen = "2026-12-27 03:09:03"
  condition:
    hash.sha256(0, filesize) == "1230e2cc819ba34813621e7c9cd2d5f82a87cc4345152bb98b8bcee470203f02"
}

rule MalwareBazaar_unknown_069_09b613d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250"
    family = "unknown"
    file_name = "09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250.elf"
    file_type = "elf"
    first_seen = "2026-12-27 03:02:54"
  condition:
    hash.sha256(0, filesize) == "09b613d62a341e9995add647e9f62e2e0bbe7a4fb700598c980b383988b01250"
}

rule MalwareBazaar_SNOWLIGHT_070_e7d8e2f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224"
    family = "SNOWLIGHT"
    file_name = "e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224.bin"
    file_type = "macho"
    first_seen = "2026-12-27 02:57:51"
  condition:
    hash.sha256(0, filesize) == "e7d8e2f1bb0522814714456fc44ffd4bcd30a114b97d2c4e2d55440dc6562224"
}

rule MalwareBazaar_NanoCore_071_efeb41b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af"
    family = "NanoCore"
    file_name = "791B8C8074DE99CFCECDEFBDAAF3C774.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:50:07"
  condition:
    hash.sha256(0, filesize) == "efeb41b46145c0a1f83b0572cd5aa1f648cfb2be6582a74d8cf8d0572ab705af"
}

rule MalwareBazaar_unknown_072_9b543cbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d"
    family = "unknown"
    file_name = "9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:47:43"
  condition:
    hash.sha256(0, filesize) == "9b543cbe28587e91e552bb4d57f76db48813e248669af772df13e7406e5b321d"
}

rule MalwareBazaar_Prometei_073_2954cd87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2954cd87866b8a7135f49829fbc15b87fcbae58a926433ab4f04a0b96030b49b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:47:07"
  condition:
    hash.sha256(0, filesize) == "2954cd87866b8a7135f49829fbc15b87fcbae58a926433ab4f04a0b96030b49b"
}

rule MalwareBazaar_Prometei_074_56c123d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56c123d26bc5a582664bf90a13018d5d3239921c7b084364be514df92196f2f1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:47:04"
  condition:
    hash.sha256(0, filesize) == "56c123d26bc5a582664bf90a13018d5d3239921c7b084364be514df92196f2f1"
}

rule MalwareBazaar_unknown_075_2c48df52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d"
    family = "unknown"
    file_name = "2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d.apk"
    file_type = "apk"
    first_seen = "2026-12-27 02:42:32"
  condition:
    hash.sha256(0, filesize) == "2c48df529291d1effdccacb1c75fdd54d956c537fcff9661a48bb2539e8e165d"
}

rule MalwareBazaar_unknown_076_e4502da6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07"
    family = "unknown"
    file_name = "e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07.exe"
    file_type = "dll"
    first_seen = "2026-12-27 02:41:43"
  condition:
    hash.sha256(0, filesize) == "e4502da6a54ddf7826afe975747317302b027d04b17f96a44f3aab0bf3693f07"
}

rule MalwareBazaar_unknown_077_baa413e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "baa413e0ff93543b0c6acbfd36ec2a66f2820047e0daa8067a0f8e62af673489"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-27 02:40:07"
  condition:
    hash.sha256(0, filesize) == "baa413e0ff93543b0c6acbfd36ec2a66f2820047e0daa8067a0f8e62af673489"
}

rule MalwareBazaar_unknown_078_be9747c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269"
    family = "unknown"
    file_name = "be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:39:49"
  condition:
    hash.sha256(0, filesize) == "be9747c8de7439b287cf99b1f00f885f4678461ce1e161cf0b9896008ebf4269"
}

rule MalwareBazaar_Snowlight_079_c9fdcd06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7"
    family = "Snowlight"
    file_name = "c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:39:41"
  condition:
    hash.sha256(0, filesize) == "c9fdcd0613d03109fd987276452b02dbaed628c3cf1aeba1cd270cfd882d5eb7"
}

rule MalwareBazaar_Prometei_080_978aef72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "978aef72bc8fbbcc6d71d07543005841bed3fae69ac29ed6f83d5de7b81dc4e2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:39:04"
  condition:
    hash.sha256(0, filesize) == "978aef72bc8fbbcc6d71d07543005841bed3fae69ac29ed6f83d5de7b81dc4e2"
}

rule MalwareBazaar_Snowlight_081_ce44d090
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9"
    family = "Snowlight"
    file_name = "ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:39:00"
  condition:
    hash.sha256(0, filesize) == "ce44d090ac4fea415d7b560dec145ccc76187ae9b1324a249699833e7147ddc9"
}

rule MalwareBazaar_Snowlight_082_43546249
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834"
    family = "Snowlight"
    file_name = "435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:56"
  condition:
    hash.sha256(0, filesize) == "435462490099f9788666dd1f52a7387527cbdaaa35fa710bd059305e62bfd834"
}

rule MalwareBazaar_Snowlight_083_2f7105e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d"
    family = "Snowlight"
    file_name = "2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:51"
  condition:
    hash.sha256(0, filesize) == "2f7105e0daaa869a4b24a9b6791432580d76b61f04b1bbddd9a5ec6a44dc514d"
}

rule MalwareBazaar_Snowlight_084_fe02ebaf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d"
    family = "Snowlight"
    file_name = "fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:46"
  condition:
    hash.sha256(0, filesize) == "fe02ebaf85c9c4d83e935697ee41727f5fbe0cece455c63518e3cf35001ba00d"
}

rule MalwareBazaar_unknown_085_69426c1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684"
    family = "unknown"
    file_name = "69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:38:41"
  condition:
    hash.sha256(0, filesize) == "69426c1e56bb78eeb5b5e926999d00a5fed96bf3471807224b127f747b08b684"
}

rule MalwareBazaar_Snowlight_086_35050723
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc"
    family = "Snowlight"
    file_name = "35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:37:50"
  condition:
    hash.sha256(0, filesize) == "35050723602d9b44ddeccb4815e7fea48bbe28c378667225ac976cc15b5f8dbc"
}

rule MalwareBazaar_unknown_087_fce67513
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1"
    family = "unknown"
    file_name = "fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:37:41"
  condition:
    hash.sha256(0, filesize) == "fce67513ff650d3963db3290a762bef290299c4ee679653e6b4218099c8e96f1"
}

rule MalwareBazaar_unknown_088_e555fc54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634"
    family = "unknown"
    file_name = "e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:37:09"
  condition:
    hash.sha256(0, filesize) == "e555fc54980b4ba057758c6471b1e83c3329bc6cf46d03a8610a7fc130d76634"
}

rule MalwareBazaar_Prometei_089_44cc4844
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44cc484488eea35cba0755e27d53dae72214005077c582888cb22c169d600f22"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-27 02:37:05"
  condition:
    hash.sha256(0, filesize) == "44cc484488eea35cba0755e27d53dae72214005077c582888cb22c169d600f22"
}

rule MalwareBazaar_unknown_090_9cf09bb0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301"
    family = "unknown"
    file_name = "9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:37:04"
  condition:
    hash.sha256(0, filesize) == "9cf09bb0433236883f3d219f6881de5bd6c4033d3e9a73ccdc69f30741d7c301"
}

rule MalwareBazaar_unknown_091_6de186b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6de186b5b0eb62c88315ba971cab21adfb98f914d3e2a6963f5f4e7d8dda8ad1"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-27 02:34:58"
  condition:
    hash.sha256(0, filesize) == "6de186b5b0eb62c88315ba971cab21adfb98f914d3e2a6963f5f4e7d8dda8ad1"
}

rule MalwareBazaar_Snowlight_092_b0416f54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b"
    family = "Snowlight"
    file_name = "b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:54"
  condition:
    hash.sha256(0, filesize) == "b0416f54c71c9bea4d1bb1bd91a622603fac513812a7b7ee67a2b1920f7c5c2b"
}

rule MalwareBazaar_unknown_093_e1edba44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1edba44ae5e6c8e0bdd2d35ec0c48fe2d0c100b182610e319408fd69b968c41"
    family = "unknown"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:50"
  condition:
    hash.sha256(0, filesize) == "e1edba44ae5e6c8e0bdd2d35ec0c48fe2d0c100b182610e319408fd69b968c41"
}

rule MalwareBazaar_Snowlight_094_e7487987
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157"
    family = "Snowlight"
    file_name = "e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:50"
  condition:
    hash.sha256(0, filesize) == "e7487987e73322d49c9a314567dbacf0b317baf2b17ebe27aa13330e09af1157"
}

rule MalwareBazaar_Snowlight_095_7628e1e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05"
    family = "Snowlight"
    file_name = "7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:45"
  condition:
    hash.sha256(0, filesize) == "7628e1e670ee691becb575b3a99d6ae67b41393a3daec22ae8fcd437415cdb05"
}

rule MalwareBazaar_Snowlight_096_fc945186
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed"
    family = "Snowlight"
    file_name = "fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:34:39"
  condition:
    hash.sha256(0, filesize) == "fc945186386767d30d41687ff40c595f1110851e71d26fcbbd36e85588b393ed"
}

rule MalwareBazaar_unknown_097_1cd1f8aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66"
    family = "unknown"
    file_name = "1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66.exe"
    file_type = "exe"
    first_seen = "2026-12-27 02:33:55"
  condition:
    hash.sha256(0, filesize) == "1cd1f8aa09d6277104d66b30778c20b70756cde9e03d952079cf35e7724a4f66"
}

rule MalwareBazaar_Snowlight_098_a96406da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56"
    family = "Snowlight"
    file_name = "a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:33:47"
  condition:
    hash.sha256(0, filesize) == "a96406dad850e1d2149c283918ddc63cf3d64f337fbe90a6aaaad189ae6daa56"
}

rule MalwareBazaar_unknown_099_851067e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f"
    family = "unknown"
    file_name = "851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:33:42"
  condition:
    hash.sha256(0, filesize) == "851067e36ca53d321c95e30b69e8fa5055850111c08b9880596eb4a59f4a045f"
}

rule MalwareBazaar_Snowlight_100_ecf3458d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085"
    family = "Snowlight"
    file_name = "ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085.elf"
    file_type = "elf"
    first_seen = "2026-12-27 02:33:37"
  condition:
    hash.sha256(0, filesize) == "ecf3458d3033c19cae69ed5498aa0a4802dbaf1fc8ee33a21b585903001f0085"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
