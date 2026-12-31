# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-31

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 651 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 651 |
| Unique family labels | 7 |
| Unique file types | 4 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 51 |
| unknown | 36 |
| SNOWLIGHT | 5 |
| Prometei | 5 |
| Hajime | 1 |
| Mozi | 1 |
| Redosdru | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 79 |
| macho | 10 |
| exe | 9 |
| sh | 2 |

## Per-Sample Analysis

### Sample 1: `b519700ee4ed2e5e`

| Field | Value |
|---|---|
| SHA-256 | `b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8` |
| Family label | `unknown` |
| File name | `b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8` |
| File type | `elf` |
| First seen | `2026-12-31 06:47:58` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04fb23cdfc4329546ab707399585c760` |
| SHA-1 | `76c624c77284bd8cc42431a3e29f86f76da34262` |
| SHA-256 | `b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8` |
| SHA3-384 | `70ea680f82e96ce13d3f11a4f3d4e7e057b5267ac2147caced6a75815018e03d98e2d275521cc12ce47aa0404203c324` |
| TLSH | `T152242A8AFC81AF2596C526BBFE2E418A331317B8D2EB71129D145F2473CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqq+:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_b519700e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8"
    family = "unknown"
    file_name = "b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8"
    file_type = "elf"
    first_seen = "2026-12-31 06:47:58"
  condition:
    hash.sha256(0, filesize) == "b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8"
}
```

### Sample 2: `b3526ca0f152ca5a`

| Field | Value |
|---|---|
| SHA-256 | `b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32` |
| Family label | `unknown` |
| File name | `b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32` |
| File type | `elf` |
| First seen | `2026-12-31 06:47:36` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ff3f0cba62fe21ab75e4cddb645425b` |
| SHA-1 | `f0871adf5c723c8392194c1aa6025598c284fb14` |
| SHA-256 | `b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32` |
| SHA3-384 | `e20952a7884769689f6b40c9dd7d615479472bc0cb9f2f471341e3bf22e26d726e966c45f77a2dd71108faf1c5068a03` |
| TLSH | `T1CF63F886BC918A9659C423BBB97D81CE331337B8D2DF7103DD141F18B6CA94F0E6A952` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3Lr:T2s/ITo7WCkybotgsJ913DhrbW4UP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_b3526ca0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32"
    family = "unknown"
    file_name = "b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32"
    file_type = "elf"
    first_seen = "2026-12-31 06:47:36"
  condition:
    hash.sha256(0, filesize) == "b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32"
}
```

### Sample 3: `39d668edd6d931da`

| Field | Value |
|---|---|
| SHA-256 | `39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51` |
| Family label | `unknown` |
| File name | `39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51` |
| File type | `elf` |
| First seen | `2026-12-31 06:45:47` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ee723ec5aee74fc3bb66b3d2c9f4c24` |
| SHA-1 | `7555e95ff78791b696d92814105e18d2d9c15e79` |
| SHA-256 | `39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51` |
| SHA3-384 | `6e0032a4faa84db68fa4d8ececfa92d58728fcb478a32f0784039bb732d23912053f48211bee606cfa79809fe5e4ad31` |
| TLSH | `T180F3198FFD81AE5546D127BBFE2E418A331317B8D2EA71129D141F2877CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPM:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_39d668ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51"
    family = "unknown"
    file_name = "39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51"
    file_type = "elf"
    first_seen = "2026-12-31 06:45:47"
  condition:
    hash.sha256(0, filesize) == "39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51"
}
```

### Sample 4: `9b69202a11a5268e`

| Field | Value |
|---|---|
| SHA-256 | `9b69202a11a5268eab904e057952e6e14076906db648386d73b9276334644070` |
| Family label | `unknown` |
| File name | `PDFコンポーネント更新_JA.exe` |
| File type | `exe` |
| First seen | `2026-12-31 06:33:21` |
| Reporter | `masaomi346` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1b0e8d97f487254ddde407c082fb2221` |
| SHA-1 | `97f5764d33a4688d26d64b489f586223e7b78c84` |
| SHA-256 | `9b69202a11a5268eab904e057952e6e14076906db648386d73b9276334644070` |
| SHA3-384 | `6474b7c9bee507e19e2c3ee50e830831c756dce2adae76d827d24516335d1cf8f3a9e9db0d97f2490584b6947adf2a1b` |
| IMPHASH | `4e2bd2c481372f7ab13b83b63b424e97` |
| TLSH | `T118764903EC6519E8C1AED5318AA69512BB717C491B3123D72BA4F3243F77BE0ADB9344` |
| SSDEEP | `49152:F5TvOIXNBr0TYOm+8g+Mlz/aT65KORFk0BM7y7ok7fDdq7lkiatGQ2KCK5KqZtAp:F1G84m+823B+07dmlkBHASE` |
| ICON-DHASH | `74e0c4c4d4d4c8d4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_9b69202a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b69202a11a5268eab904e057952e6e14076906db648386d73b9276334644070"
    family = "unknown"
    file_name = "PDFコンポーネント更新_JA.exe"
    file_type = "exe"
    first_seen = "2026-12-31 06:33:21"
  condition:
    hash.sha256(0, filesize) == "9b69202a11a5268eab904e057952e6e14076906db648386d73b9276334644070"
}
```

### Sample 5: `5684e42985edd8f5`

| Field | Value |
|---|---|
| SHA-256 | `5684e42985edd8f567a583ffb2f5eb5f55948b6231df469444b545ad71888d9e` |
| Family label | `unknown` |
| File name | `5684e42985edd8f5.bin` |
| File type | `elf` |
| First seen | `2026-12-31 06:25:35` |
| Reporter | `Tuxxin` |
| Tags | `elf, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a0aa67126fe1619258ddc997e05f0d62` |
| SHA-1 | `7ff6d70a983622fdef586e859de24679828e2547` |
| SHA-256 | `5684e42985edd8f567a583ffb2f5eb5f55948b6231df469444b545ad71888d9e` |
| SHA3-384 | `4fbf886aaa811c1b56c802e834ee6eddf02f6d4e415cb7a3c1b361a6a60ec850983ffd02a4dd0664b055d2aed0946d15` |
| TLSH | `T1FBE17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3IJheuhip5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb4JhAHZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_5684e429
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5684e42985edd8f567a583ffb2f5eb5f55948b6231df469444b545ad71888d9e"
    family = "unknown"
    file_name = "5684e42985edd8f5.bin"
    file_type = "elf"
    first_seen = "2026-12-31 06:25:35"
  condition:
    hash.sha256(0, filesize) == "5684e42985edd8f567a583ffb2f5eb5f55948b6231df469444b545ad71888d9e"
}
```

### Sample 6: `12d6876103ab84d4`

| Field | Value |
|---|---|
| SHA-256 | `12d6876103ab84d426cdb89368e7440151c44067d78b39b38e422f8d5d447d41` |
| Family label | `unknown` |
| File name | `12d6876103ab84d4.bin` |
| File type | `elf` |
| First seen | `2026-12-31 06:25:27` |
| Reporter | `Tuxxin` |
| Tags | `elf, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de2191da60c3abcbc7023944fc0373ea` |
| SHA-1 | `08ce95cbc4c1215310cd1153df2da05bb0a3dd15` |
| SHA-256 | `12d6876103ab84d426cdb89368e7440151c44067d78b39b38e422f8d5d447d41` |
| SHA3-384 | `ca85e10715a9ffa0c1ff494ba178fcfa1ebf69ff6afb9ff27c8e21f246e64bf3b9d43dc1af85c984e31f43c6003622ae` |
| TLSH | `T1C0124047A2D0CE3FC8D953384467122472B794BEDF629723064915B63F423E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS61H5ML09V1J9G8Ym4C+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHuZMWT1YmohrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_12d68761
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12d6876103ab84d426cdb89368e7440151c44067d78b39b38e422f8d5d447d41"
    family = "unknown"
    file_name = "12d6876103ab84d4.bin"
    file_type = "elf"
    first_seen = "2026-12-31 06:25:27"
  condition:
    hash.sha256(0, filesize) == "12d6876103ab84d426cdb89368e7440151c44067d78b39b38e422f8d5d447d41"
}
```

### Sample 7: `d1e1353310fbdce5`

| Field | Value |
|---|---|
| SHA-256 | `d1e1353310fbdce57ba09a20adcad11444988503b1bd0267f382ea4520866a35` |
| Family label | `unknown` |
| File name | `d1e1353310fbdce5.bin` |
| File type | `elf` |
| First seen | `2026-12-31 06:25:18` |
| Reporter | `Tuxxin` |
| Tags | `elf, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b98bd61b0fe5dc12a1869fb8cd8027d9` |
| SHA-1 | `b2da9622cb2cd711a186ce8a94d6945f53730d2d` |
| SHA-256 | `d1e1353310fbdce57ba09a20adcad11444988503b1bd0267f382ea4520866a35` |
| SHA3-384 | `f8047054b5e4e481578cb2703a14b8b91421c02f39cd38677878951510b6f5c6a664f9b10f5593cea00dd4dbbf9678ed` |
| TLSH | `T1CFE16217E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw31Jheuhib5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbFJhANZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_d1e13533
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1e1353310fbdce57ba09a20adcad11444988503b1bd0267f382ea4520866a35"
    family = "unknown"
    file_name = "d1e1353310fbdce5.bin"
    file_type = "elf"
    first_seen = "2026-12-31 06:25:18"
  condition:
    hash.sha256(0, filesize) == "d1e1353310fbdce57ba09a20adcad11444988503b1bd0267f382ea4520866a35"
}
```

### Sample 8: `9e4e82b19e00caed`

| Field | Value |
|---|---|
| SHA-256 | `9e4e82b19e00caedf8d9f9f71c7415d21b469913c0b209bf45a74ff7f4117ece` |
| Family label | `unknown` |
| File name | `pool-agent-linux-mips` |
| File type | `elf` |
| First seen | `2026-12-31 06:17:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `75a127c71370f6819fd1f7cba77ca06f` |
| SHA-1 | `aea44236ffa10c59adb0bae29ca6f7c59bbfc33c` |
| SHA-256 | `9e4e82b19e00caedf8d9f9f71c7415d21b469913c0b209bf45a74ff7f4117ece` |
| SHA3-384 | `b0d518a75a174e1cf5799a0cef0bff0bf457dcf331aa694c422fb3790e8b59017c6f762ec2ed672c36d6d638d3e52a52` |
| TLSH | `T1766607136F28EB0EC21861340DB1CAD427692C9901D7952BB691F319F9F21BC9E6EDF1` |
| TELFHASH | `t1b09002101945540d256408785d3cf30165e0a82290352419bb441eb2804c41b220c464` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:yk66mpxTci3h1RCe0nctov7a9hPIXAcUk1QyHP3cOlF3rcogE4UX73CcHHEt5EG:da9R8kOzh407ycnEjEG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_9e4e82b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e4e82b19e00caedf8d9f9f71c7415d21b469913c0b209bf45a74ff7f4117ece"
    family = "unknown"
    file_name = "pool-agent-linux-mips"
    file_type = "elf"
    first_seen = "2026-12-31 06:17:04"
  condition:
    hash.sha256(0, filesize) == "9e4e82b19e00caedf8d9f9f71c7415d21b469913c0b209bf45a74ff7f4117ece"
}
```

### Sample 9: `8b91bd723b77e7f2`

| Field | Value |
|---|---|
| SHA-256 | `8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62` |
| Family label | `Mirai` |
| File name | `8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62` |
| File type | `elf` |
| First seen | `2026-12-31 06:16:41` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b9072fe2d068434dbc412f15e73ae06` |
| SHA-1 | `e8264f6f1fc7eb6c506755363a4f74460f78297e` |
| SHA-256 | `8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62` |
| SHA3-384 | `bc6017c907d27b11dcc838e799ca0bb2a70fabda0c18efed0577012fe6eb9f8c2dbd94eb505d252ddf444b8460ad1860` |
| TLSH | `T159231781BC82869699D413BFF97E41CD331273B9D2DF7102CD115F18B6CA94F0E6AA92` |
| SSDEEP | `768:CMn1EjZA//+1vTRfRiOC7wYqT4JqsWA3B5d7I9ybMioW+j/LsYtXO0Currh33PX:CMn12A//SrRftY97WARbIcbboW+zLsYn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_8b91bd72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62"
    family = "Mirai"
    file_name = "8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62"
    file_type = "elf"
    first_seen = "2026-12-31 06:16:41"
  condition:
    hash.sha256(0, filesize) == "8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62"
}
```

### Sample 10: `5e9a8941fc1ad738`

| Field | Value |
|---|---|
| SHA-256 | `5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76` |
| Family label | `Mirai` |
| File name | `5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76` |
| File type | `elf` |
| First seen | `2026-12-31 06:16:01` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f88cc43bda95cd648f7360b1ccc40fd3` |
| SHA-1 | `986fdfa2034a3b85de0140ef93002fda60232e18` |
| SHA-256 | `5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76` |
| SHA3-384 | `25b4c66ceded30415546b518768413c9d67c0871fb47461052b76e11b26d194d559a80e0a137fecc33a726034d8a4ea1` |
| TLSH | `T1B0D2E781AC8285668AD813BFB93D01CD3316B3BAD1CE7152CD565F08B7C994F0DA7A93` |
| SSDEEP | `768:CMn1EjZA//+1vTRfRiOC7wYqT4JqsWA3B5d7I9yI:CMn12A//SrRftY97WARbIcI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_5e9a8941
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76"
    family = "Mirai"
    file_name = "5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76"
    file_type = "elf"
    first_seen = "2026-12-31 06:16:01"
  condition:
    hash.sha256(0, filesize) == "5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76"
}
```

### Sample 11: `6b12f91cb7846e61`

| Field | Value |
|---|---|
| SHA-256 | `6b12f91cb7846e61a050a2da89633a602371716b260e1cdc7832bd2a39c33618` |
| Family label | `Mirai` |
| File name | `px86` |
| File type | `elf` |
| First seen | `2026-12-31 06:15:30` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7621a0157eaa6baf01a160a99224e2be` |
| SHA-1 | `69cb3b0a523881b671ace6b203dc61d5d40a7625` |
| SHA-256 | `6b12f91cb7846e61a050a2da89633a602371716b260e1cdc7832bd2a39c33618` |
| SHA3-384 | `6e455e075b14c825faacd52d1c8b83e3212e0a1dee8425447a7b538c9e3d8bfc5a6d39de03e390543aa776f57d977eaf` |
| TLSH | `T14DD35CC1F643D0F5E98201F1103BA7259B76D43A983BE742D77B69319CA3690AA2B35C` |
| TELFHASH | `t11e610af5baba0ce867509803d28e5b32bd0dabbf246076b705f715a4327694241bfc35` |
| SSDEEP | `1536:VC8MNae/IUDXocVz3qigOuTsQ8rvvAshat4/f1lDW80aACrTSZRZo3oyl9tz:MLoez3qig6Tv3m4/9lDP02+F+fz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_6b12f91c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b12f91cb7846e61a050a2da89633a602371716b260e1cdc7832bd2a39c33618"
    family = "Mirai"
    file_name = "px86"
    file_type = "elf"
    first_seen = "2026-12-31 06:15:30"
  condition:
    hash.sha256(0, filesize) == "6b12f91cb7846e61a050a2da89633a602371716b260e1cdc7832bd2a39c33618"
}
```

### Sample 12: `e82dc40b53388291`

| Field | Value |
|---|---|
| SHA-256 | `e82dc40b53388291b5c8e9e951d36429530485d79437ce1902b220f8f6867235` |
| Family label | `Mirai` |
| File name | `kla.sh` |
| File type | `sh` |
| First seen | `2026-12-31 06:10:20` |
| Reporter | `RogueBoulder3285` |
| Tags | `cowrie, honeypot, Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fed019df8db9c270f00da322f0bbb28a` |
| SHA-1 | `58d96d9a9f5caa105ed12909dd23c0722caf33d4` |
| SHA-256 | `e82dc40b53388291b5c8e9e951d36429530485d79437ce1902b220f8f6867235` |
| SHA3-384 | `ab8468c1ea277f29274c31dc818431b3c5d94f367707ed1f1b40b5aa9437790ea9c63e4474800db82553b384b7b90c8a` |
| TLSH | `T10C81ABF5F87086327DCC5A3DE249142919C32CBF66767A14302FBC603F4D54AA50A236` |
| SSDEEP | `48:HWQm/65Wza4/Gl80IC8s5aTVKwO00TSvBvIY8KxoYknpgqtsUIxwqglS4ypS6yWL:HWQm/65Wza4/GlJIK5EV/5+w7xfr2JM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_e82dc40b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e82dc40b53388291b5c8e9e951d36429530485d79437ce1902b220f8f6867235"
    family = "Mirai"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-31 06:10:20"
  condition:
    hash.sha256(0, filesize) == "e82dc40b53388291b5c8e9e951d36429530485d79437ce1902b220f8f6867235"
}
```

### Sample 13: `9e65e9f4dbcf44c0`

| Field | Value |
|---|---|
| SHA-256 | `9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f` |
| Family label | `unknown` |
| File name | `9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f` |
| File type | `elf` |
| First seen | `2026-12-31 05:53:12` |
| Reporter | `Portfwd` |
| Tags | `arm, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `693e26c12e6c2e8ac9d6196a9ee28e38` |
| SHA-1 | `ca7154f0edc4445cd5b1bdc25ed423537b371c29` |
| SHA-256 | `9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f` |
| SHA3-384 | `c653ef6b5c23693ede861719de860331bd998407fa9a6d7fb4e3ec60b89b4c01f05c413e5fdfa89c5ed63af7c57a191d` |
| TLSH | `T12B461897B8D24982C4E43677BDBE81C433631EBA9B8616566D04FE383EBE1D90E34354` |
| TELFHASH | `t17ae06192c69d13cc0bdac05e0306064749f535fd1b11bb94cecd735b0dc24c0b18e415` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:veiO3yH3/eBJgdPvTJJGgB40Q2joUq4dig5Eo:veiOiPeBJmnVeUqYEo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_9e65e9f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f"
    family = "unknown"
    file_name = "9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f"
    file_type = "elf"
    first_seen = "2026-12-31 05:53:12"
  condition:
    hash.sha256(0, filesize) == "9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f"
}
```

### Sample 14: `e8d11d6f7ae4ace3`

| Field | Value |
|---|---|
| SHA-256 | `e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028` |
| Family label | `Mirai` |
| File name | `e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028` |
| File type | `elf` |
| First seen | `2026-12-31 05:45:10` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `102a2468dd549bfefd159e2b16d252af` |
| SHA-1 | `635f5088cfbc5591973b5d081f9c8ef2d5ee267e` |
| SHA-256 | `e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028` |
| SHA3-384 | `b4e39dee64c4f03bfeec48e378f0c6a74b166bf04dbe2346326b30c827abcd28c4799a8708747e403d7f93ac69e9fed5` |
| TLSH | `T107B3079BBC919E5945D413BBBE6E418E330323B8D2DF7113DD141F18B6CA94F0E6A682` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQg6:T2s/gAWuboqsJ9xcJxspJBqQg6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_014_e8d11d6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028"
    family = "Mirai"
    file_name = "e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028"
    file_type = "elf"
    first_seen = "2026-12-31 05:45:10"
  condition:
    hash.sha256(0, filesize) == "e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028"
}
```

### Sample 15: `be34a6c01a54f5f1`

| Field | Value |
|---|---|
| SHA-256 | `be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6` |
| Family label | `Mirai` |
| File name | `be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6` |
| File type | `elf` |
| First seen | `2026-12-31 05:44:47` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `723435e5e8653eef850120073d7bda09` |
| SHA-1 | `d2f7ec3734716e087588e006b785032b8a70770d` |
| SHA-256 | `be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6` |
| SHA3-384 | `3f0fbaad6df386988369a6d86f1f3829df05a82a0313abbb3fc08f856285808b466f4f349147d18c883a7f0f9e025e84` |
| TLSH | `T101D2D785AC8285668AD813BFF93D41CD3312B3BAD1CE7152CD115F08B6CA94F0DA7A93` |
| SSDEEP | `768:CMn1EjZA//+1vTRfRiOC7wYqT4JqsWA3B5d7I9ybME:CMn12A//SrRftY97WARbIcbl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_be34a6c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6"
    family = "Mirai"
    file_name = "be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6"
    file_type = "elf"
    first_seen = "2026-12-31 05:44:47"
  condition:
    hash.sha256(0, filesize) == "be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6"
}
```

### Sample 16: `af34eae068ffc6ef`

| Field | Value |
|---|---|
| SHA-256 | `af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a` |
| Family label | `Mirai` |
| File name | `af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a` |
| File type | `elf` |
| First seen | `2026-12-31 05:44:26` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1d32e5eea1141bbb69a6dbae03466c29` |
| SHA-1 | `28e94b50f846df83d489c9179d35352f4e1ff22e` |
| SHA-256 | `af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a` |
| SHA3-384 | `5286e7e6e121b2b07c948d347446eb67fa1e2f1cecfa3dea7bed71617dae67a4d9d6b2a56182c7d381192f8b9d352026` |
| TLSH | `T13FC3099BBC81DE6546C0277BFE2E418E330327B4D1DF71139D141F68B68A94F0E6A652` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaN:T2s/gAWuboqsJ9xcJxspJBqQgTuaN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_af34eae0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a"
    family = "Mirai"
    file_name = "af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a"
    file_type = "elf"
    first_seen = "2026-12-31 05:44:26"
  condition:
    hash.sha256(0, filesize) == "af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a"
}
```

### Sample 17: `a943f8ec8d0bda4d`

| Field | Value |
|---|---|
| SHA-256 | `a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c` |
| Family label | `Mirai` |
| File name | `a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c` |
| File type | `elf` |
| First seen | `2026-12-31 05:44:04` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40127009985a78a5ee32747307bc5513` |
| SHA-1 | `2f1a2c3dacfebb7817e7fe34bbe1e8b4b5714d7f` |
| SHA-256 | `a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c` |
| SHA3-384 | `13f99cb7e904d4193e32bdb968f4a08faffe1cc44e1f00fc89c6a69f62dca9d3ad959b9c161d65149d1c647a8b26415f` |
| TLSH | `T132C3188BFC91DE6946C0277BFE2E418A330327B4D1DF71539D141F28B68A94F0E6A652` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJP:T2s/gAWuboqsJ9xcJxspJBqQgTuaJP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_a943f8ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c"
    family = "Mirai"
    file_name = "a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c"
    file_type = "elf"
    first_seen = "2026-12-31 05:44:04"
  condition:
    hash.sha256(0, filesize) == "a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c"
}
```

### Sample 18: `79caf70c65d89f20`

| Field | Value |
|---|---|
| SHA-256 | `79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa` |
| Family label | `Hajime` |
| File name | `79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa` |
| File type | `elf` |
| First seen | `2026-12-31 05:34:48` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7200e9ad2d1b3817d760e71cfefde510` |
| SHA-1 | `996075797b2378bd2153031065ec6a26c502f330` |
| SHA-256 | `79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa` |
| SHA3-384 | `96d4756df5c1986c03b46253ae08b69921140c30bb7c659b1e81dc887c7974841bf3b10cac20025f85ac90d4e005e711` |
| TLSH | `T13CF020F85BC45E57E9F821BDD46D43B12702C755D55BF757D01444181C03064AF5E690` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqDTAZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqIsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_018_79caf70c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa"
    family = "Hajime"
    file_name = "79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa"
    file_type = "elf"
    first_seen = "2026-12-31 05:34:48"
  condition:
    hash.sha256(0, filesize) == "79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa"
}
```

### Sample 19: `264563def4c44c61`

| Field | Value |
|---|---|
| SHA-256 | `264563def4c44c6122fa9f6419fde31ee846c6e1b18bd0c081532664eefe7b2c` |
| Family label | `unknown` |
| File name | `DTO-Launcher.exe` |
| File type | `exe` |
| First seen | `2026-12-31 05:32:20` |
| Reporter | `KnownSpotter` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b77f9e37fa10fc30c3e127eb59a41a35` |
| SHA-1 | `3fd2f4c9823409663e78eea4ca0e8510699b6212` |
| SHA-256 | `264563def4c44c6122fa9f6419fde31ee846c6e1b18bd0c081532664eefe7b2c` |
| SHA3-384 | `21726016b65a0252f4071c55c8c9d78e13dcbb19e1fa558eb3990c909f51ea3a98b28123e32242f767644d9104eddd1e` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T12BD37C4533FC8761E2FF6F7929B052900B71FA6B9A31DB4D0D9964AD0C71BC08925BA3` |
| SSDEEP | `3072:BXMVferM/r56GxbWbE/QGqfozdxU2G6ltG3z5L/cS3tIwZGjK:BXMJerM/r57YGq8FeD5L/cS3tIaI` |
| ICON-DHASH | `2411a22496c92500` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_264563de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "264563def4c44c6122fa9f6419fde31ee846c6e1b18bd0c081532664eefe7b2c"
    family = "unknown"
    file_name = "DTO-Launcher.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:32:20"
  condition:
    hash.sha256(0, filesize) == "264563def4c44c6122fa9f6419fde31ee846c6e1b18bd0c081532664eefe7b2c"
}
```

### Sample 20: `2ebe04ae566c4932`

| Field | Value |
|---|---|
| SHA-256 | `2ebe04ae566c4932a9d5718c3ee59d92164384c86d285b732527d8b3cfb5daab` |
| Family label | `unknown` |
| File name | `macho_2ebe04ae566c.bin` |
| File type | `macho` |
| First seen | `2026-12-31 05:28:11` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `113603e4594a36f9a7c33f321f5a5950` |
| SHA-1 | `5d02dd5d4df3a92a11e434c0bba2fe7f680bdb4f` |
| SHA-256 | `2ebe04ae566c4932a9d5718c3ee59d92164384c86d285b732527d8b3cfb5daab` |
| SHA3-384 | `83f29f59ea6744a1261bdd3fb11d5258aa35c2d9262bb9cfd21cb38836a4b3b91dcb5ad61111d45245b1bdb95838e6eb` |
| TLSH | `T13A061204A2A372EBE68593720C796F155D904ED09AC4FFFA4635CBB67931B53B8A3130` |
| SSDEEP | `49152:3LCtpL9nap7tynugm4zpDY2TjsZvGP6Yvjpw9TVonh12N2o2ozhrE:eoVvGP6Yvv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_2ebe04ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ebe04ae566c4932a9d5718c3ee59d92164384c86d285b732527d8b3cfb5daab"
    family = "unknown"
    file_name = "macho_2ebe04ae566c.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:28:11"
  condition:
    hash.sha256(0, filesize) == "2ebe04ae566c4932a9d5718c3ee59d92164384c86d285b732527d8b3cfb5daab"
}
```

### Sample 21: `ccf69499a9876f30`

| Field | Value |
|---|---|
| SHA-256 | `ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593` |
| Family label | `unknown` |
| File name | `ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593.exe` |
| File type | `exe` |
| First seen | `2026-12-31 05:27:43` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a9c9ffe4016b366c27c522be4a5b6b4` |
| SHA-1 | `9a2773f9d248fec1f1aabe1a294b7cdb75c65360` |
| SHA-256 | `ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593` |
| SHA3-384 | `41da488c0ff8371a596249868cc0c20d34b2d7bf3d2ad426caccfadfac59de57ba4b0cbc24d43070ddd73478c7c4bc62` |
| IMPHASH | `3225847e3290111d44f86d0a445570f5` |
| TLSH | `T1B3B601A099FDFDDEFF14A0F080FC896886A5AE9C88B091CDA77CE53D2976B505085D43` |
| SSDEEP | `196608:0JFnLJ6ISK+T6eK5Kk0ZsHg460H/nmedOQ0F8J9cznz/z61ksEe6SPNZa:0JFnNG63Kk0ZsAfomhF8J6zz21ks8KNZ` |
| ICON-DHASH | `d43371e83216ece8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_ccf69499
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593"
    family = "unknown"
    file_name = "ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:27:43"
  condition:
    hash.sha256(0, filesize) == "ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593"
}
```

### Sample 22: `8e3f4e221200e870`

| Field | Value |
|---|---|
| SHA-256 | `8e3f4e221200e8705e8e20d015459c4244aa9e56c0aee46ab8fbe325de176bba` |
| Family label | `unknown` |
| File name | `8e3f4e221200e870.bin` |
| File type | `macho` |
| First seen | `2026-12-31 05:23:54` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `24d1e982cd8f46170d3ac02fcc083d4e` |
| SHA-1 | `ee2811c855ea36900021082396ce2a41d97b1cbb` |
| SHA-256 | `8e3f4e221200e8705e8e20d015459c4244aa9e56c0aee46ab8fbe325de176bba` |
| SHA3-384 | `b72b0552c3d05c79409b67e713b80e90d509b198c5f01fafbfd4fe2a30acab7ea42a2fd1f57e79feb0ab00902d374961` |
| TLSH | `T125F24E139B1C1A61C09C633C92BB1B026236F5D086C56B674B10C76CAFCA3C5BEB5D8B` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMR2rPlxkllLRgowjWaXLRgoz0MLAR:MGL7IKo4Gxcf/mJf5lilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_8e3f4e22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e3f4e221200e8705e8e20d015459c4244aa9e56c0aee46ab8fbe325de176bba"
    family = "unknown"
    file_name = "8e3f4e221200e870.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:23:54"
  condition:
    hash.sha256(0, filesize) == "8e3f4e221200e8705e8e20d015459c4244aa9e56c0aee46ab8fbe325de176bba"
}
```

### Sample 23: `0c6cef2bf72ef142`

| Field | Value |
|---|---|
| SHA-256 | `0c6cef2bf72ef142a442c797e3dbce1821626888702ba3e3332ae3885ec64af0` |
| Family label | `unknown` |
| File name | `0c6cef2bf72ef142.bin` |
| File type | `macho` |
| First seen | `2026-12-31 05:23:47` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1bdfaa2cb7b764724f9c510f9bddb94` |
| SHA-1 | `908f0ba0f19f1ee7a1200b530291106d31069668` |
| SHA-256 | `0c6cef2bf72ef142a442c797e3dbce1821626888702ba3e3332ae3885ec64af0` |
| SHA3-384 | `d438c34aed46843bf1e5264fc1c3ac4cf07421e5614478acf03f590de55b593dde00e001622c28e2fdbc2026961a2e26` |
| TLSH | `T155F25F139B1C0A61C05D633C92BB1B026276F5D086C56B674B10C72CAFCA3C5BEB5D87` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMRcPlxkllLRgowjWaXLRgoz0MLAau:MGL7IKo4Gxcf/mJfblilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_0c6cef2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c6cef2bf72ef142a442c797e3dbce1821626888702ba3e3332ae3885ec64af0"
    family = "unknown"
    file_name = "0c6cef2bf72ef142.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:23:47"
  condition:
    hash.sha256(0, filesize) == "0c6cef2bf72ef142a442c797e3dbce1821626888702ba3e3332ae3885ec64af0"
}
```

### Sample 24: `5d6f85bed67a1c77`

| Field | Value |
|---|---|
| SHA-256 | `5d6f85bed67a1c77be9679e89c8c3bc15a26e0e18887a848d03178bb139921d9` |
| Family label | `unknown` |
| File name | `5d6f85bed67a1c77.bin` |
| File type | `elf` |
| First seen | `2026-12-31 05:23:40` |
| Reporter | `Tuxxin` |
| Tags | `elf, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `728a5242150b2385bed7c2c8cb0a94b1` |
| SHA-1 | `f83e2e615f94fda5e1c5dc5914b65e8356c5b8c0` |
| SHA-256 | `5d6f85bed67a1c77be9679e89c8c3bc15a26e0e18887a848d03178bb139921d9` |
| SHA3-384 | `8fa3fff384f801ab52247f8c1ce7102aab915ff9e6073dc38904126e65a0b579fa43186f32708288b0e78d586d2bd5b4` |
| TLSH | `T129E18217E2E2CD32D8D0137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3DJheuhiR5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbzJhAvZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_5d6f85be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d6f85bed67a1c77be9679e89c8c3bc15a26e0e18887a848d03178bb139921d9"
    family = "unknown"
    file_name = "5d6f85bed67a1c77.bin"
    file_type = "elf"
    first_seen = "2026-12-31 05:23:40"
  condition:
    hash.sha256(0, filesize) == "5d6f85bed67a1c77be9679e89c8c3bc15a26e0e18887a848d03178bb139921d9"
}
```

### Sample 25: `262f57d64b75b283`

| Field | Value |
|---|---|
| SHA-256 | `262f57d64b75b2833dfb723b9790e172eb103b627c98dd7427567c616f04d38c` |
| Family label | `SNOWLIGHT` |
| File name | `262f57d64b75b283.bin` |
| File type | `macho` |
| First seen | `2026-12-31 05:23:33` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0f47dede051925601766862d71a2db43` |
| SHA-1 | `764ff1a5ed5bc41a2f44a7093f19a55aaa8b605b` |
| SHA-256 | `262f57d64b75b2833dfb723b9790e172eb103b627c98dd7427567c616f04d38c` |
| SHA3-384 | `1276d99354208e1181561f0018e62d37adeeeb24ba680301caf8a334c557094f21f39309a26c406749821b90df883656` |
| TLSH | `T156E25E43675C5929C04D83BA22FB1B976609F8A009D45B432F90DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEY5DbDP67li97WsC/wYjqclS06W1YbqclSl:GI2Y5DbDytwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_025_262f57d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "262f57d64b75b2833dfb723b9790e172eb103b627c98dd7427567c616f04d38c"
    family = "SNOWLIGHT"
    file_name = "262f57d64b75b283.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:23:33"
  condition:
    hash.sha256(0, filesize) == "262f57d64b75b2833dfb723b9790e172eb103b627c98dd7427567c616f04d38c"
}
```

### Sample 26: `48c0a488ff8e3811`

| Field | Value |
|---|---|
| SHA-256 | `48c0a488ff8e3811f20221f50f3214441e709e665a61e9cc1f90ba7f1eb975de` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-31 05:16:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36225352692eda4cddda7e75e684adfd` |
| SHA-1 | `3053b0b5f3421930fa51c98b1b1b47ccf952d262` |
| SHA-256 | `48c0a488ff8e3811f20221f50f3214441e709e665a61e9cc1f90ba7f1eb975de` |
| SHA3-384 | `390579080dd4d5d2d06687b5c126a50d77abdfb242c1ebd7ca62767f45d3b41ba35aae25c210636d1e3ae6f5911e5680` |
| TLSH | `T10FB39E72C4B86E54D04859F4B8745F398B17E89081671EFAE4A9C3B994C3FD8B14B3B8` |
| SSDEEP | `3072:xMPOPSkcw62LcwPzsKlQhPYa88m8lW2FgF7G4/XpEb:R0p+IWpEb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_48c0a488
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48c0a488ff8e3811f20221f50f3214441e709e665a61e9cc1f90ba7f1eb975de"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-31 05:16:03"
  condition:
    hash.sha256(0, filesize) == "48c0a488ff8e3811f20221f50f3214441e709e665a61e9cc1f90ba7f1eb975de"
}
```

### Sample 27: `6e13b4cbfb0034dc`

| Field | Value |
|---|---|
| SHA-256 | `6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5` |
| Family label | `unknown` |
| File name | `6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5` |
| File type | `elf` |
| First seen | `2026-12-31 05:14:24` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `985ea36649fd697542738f9733ac7363` |
| SHA-1 | `55e3dd58668635852467968849f237a00b62322c` |
| SHA-256 | `6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5` |
| SHA3-384 | `ecdefea016c891681e1978e723b4b270e6f2ac67a102412b4ddf22997af119817161f9f5fba8fa162e0cef2d0e90fc58` |
| TLSH | `T1C583089ABC819A9555D413BBBA7E85CE330323B8D2DF7103CD055F18B6CA94F0E7A642` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3LEVwjUt87HwA:T2s/ITo7WCkybotgsJ913DhrbW4UYSxf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_6e13b4cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5"
    family = "unknown"
    file_name = "6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5"
    file_type = "elf"
    first_seen = "2026-12-31 05:14:24"
  condition:
    hash.sha256(0, filesize) == "6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5"
}
```

### Sample 28: `f366f71cd4df3072`

| Field | Value |
|---|---|
| SHA-256 | `f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4` |
| Family label | `Mirai` |
| File name | `f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4` |
| File type | `elf` |
| First seen | `2026-12-31 05:13:49` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b331cf9fdfce63f8ae7e50cc08664156` |
| SHA-1 | `c86ab854739065e5945b41665e90a8734b3864ab` |
| SHA-256 | `f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4` |
| SHA3-384 | `d8e83c2ea5e7482878c76cc3543d76ee5ce1cac5c9cd1839f81421946773a375e49907ba00ccf798ac5f1849b542105c` |
| TLSH | `T1F0543A8AFD81AE25D5C122BBFE2F428A331317B8D2EB71129D145F2476CA94F0F7A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_f366f71c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4"
    family = "Mirai"
    file_name = "f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4"
    file_type = "elf"
    first_seen = "2026-12-31 05:13:49"
  condition:
    hash.sha256(0, filesize) == "f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4"
}
```

### Sample 29: `9923759cc5b50bc8`

| Field | Value |
|---|---|
| SHA-256 | `9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c` |
| Family label | `Mirai` |
| File name | `9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c` |
| File type | `elf` |
| First seen | `2026-12-31 05:13:07` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fb8f14f020e298f6136af23138819b20` |
| SHA-1 | `af61d0e5033d66fc3e940d214189d284cdbf9b59` |
| SHA-256 | `9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c` |
| SHA3-384 | `758069a1955ce4596c53d632db14ac045df78c18044ab9c149d4b6690ec593b6a1cb1196b4d95fe1ed2df86f993894d7` |
| TLSH | `T12E342A8AFD81AF65D5C4227BFE2F428A33131BB8D2EA71129D145F2476CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOK:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_9923759c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c"
    family = "Mirai"
    file_name = "9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c"
    file_type = "elf"
    first_seen = "2026-12-31 05:13:07"
  condition:
    hash.sha256(0, filesize) == "9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c"
}
```

### Sample 30: `1818c14205c54c0b`

| Field | Value |
|---|---|
| SHA-256 | `1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123` |
| Family label | `Mirai` |
| File name | `1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123` |
| File type | `elf` |
| First seen | `2026-12-31 05:12:08` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43d567322183bf8f8002b326329d411c` |
| SHA-1 | `58d602a51e92c81d4babe20f5aa5f3abc521e93a` |
| SHA-256 | `1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123` |
| SHA3-384 | `3aa7dda47062e2b175af6aa47847dca5dc215f0d8149f1b1432b20da383e5ff70d3ba914ba340c7b05dd6bdafe64e581` |
| TLSH | `T1E844398AFD80AF25D5C5267BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJs:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_1818c142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123"
    family = "Mirai"
    file_name = "1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123"
    file_type = "elf"
    first_seen = "2026-12-31 05:12:08"
  condition:
    hash.sha256(0, filesize) == "1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123"
}
```

### Sample 31: `95679a8678e8adfc`

| Field | Value |
|---|---|
| SHA-256 | `95679a8678e8adfc959bb7d3db1969e820dc4eb4553e131be47000d3d0b39e01` |
| Family label | `unknown` |
| File name | `Z-Library-latest.exe` |
| File type | `exe` |
| First seen | `2026-12-31 05:01:38` |
| Reporter | `mhalvorsen_zlib` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b0761d3cc9da5362edf9205bfa6afb17` |
| SHA-1 | `dabcd5dc5a16597b1fc97b621bf16c191e59c1ee` |
| SHA-256 | `95679a8678e8adfc959bb7d3db1969e820dc4eb4553e131be47000d3d0b39e01` |
| SHA3-384 | `baa859cbb400672610178ac71fadfe0474a2dc85ef65f3fabc77e328f201bfb521acb232238f7810be361da6329f2901` |
| IMPHASH | `b34f154ec913d2d2c435cbd644e91687` |
| TLSH | `T19298339CAEA2FC31C10FC53AD07A0C13C1AAAC5397DB605B67A4732904F15F9A967E35` |
| SSDEEP | `3145728:DfTm4Wy7b9WpZIUW6QsBzolNQ4V7Rsuxy+w1y6ZBt4XGieZXlJPZ8jsQ:jC4W5/W2O1RsX+0y0BuXE/dQ` |
| ICON-DHASH | `b449cba61626369a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_95679a86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95679a8678e8adfc959bb7d3db1969e820dc4eb4553e131be47000d3d0b39e01"
    family = "unknown"
    file_name = "Z-Library-latest.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:01:38"
  condition:
    hash.sha256(0, filesize) == "95679a8678e8adfc959bb7d3db1969e820dc4eb4553e131be47000d3d0b39e01"
}
```

### Sample 32: `5e1160869754542a`

| Field | Value |
|---|---|
| SHA-256 | `5e1160869754542afc4fc993e2baa25f3fdec93f3c7740b93fc969f66c0f3e97` |
| Family label | `unknown` |
| File name | `Z-Library-portable-latest.exe` |
| File type | `exe` |
| First seen | `2026-12-31 05:01:16` |
| Reporter | `mhalvorsen_zlib` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3d6104da964cf6aed3ea5218a1775c8` |
| SHA-1 | `5897004c4f23f3e3fef0b6ce47be9ae475c221df` |
| SHA-256 | `5e1160869754542afc4fc993e2baa25f3fdec93f3c7740b93fc969f66c0f3e97` |
| SHA3-384 | `86190fa8ea2f007dfb8e02ffce9f49d06948c17594c3c67c19d14ece57529e207ab2ffbab2db556ca1952a45eecb8de7` |
| IMPHASH | `b34f154ec913d2d2c435cbd644e91687` |
| TLSH | `T10048339AA26D6E38F633A5F166D2C11481AF8F56324AFB98327CB3F439C14607C5E534` |
| SSDEEP | `3145728:YiYs/cXz7gIsKFL8BxUDDWp20EIFci7tUeX8gB7:YJ6fKFjDDWfFZ97x` |
| ICON-DHASH | `e8b6968c8eaa88f0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_5e116086
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e1160869754542afc4fc993e2baa25f3fdec93f3c7740b93fc969f66c0f3e97"
    family = "unknown"
    file_name = "Z-Library-portable-latest.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:01:16"
  condition:
    hash.sha256(0, filesize) == "5e1160869754542afc4fc993e2baa25f3fdec93f3c7740b93fc969f66c0f3e97"
}
```

### Sample 33: `8edd752e894fcd98`

| Field | Value |
|---|---|
| SHA-256 | `8edd752e894fcd98e0d885e689e95da5c1538d910f70f76cdeb37c2a3cc76bc2` |
| Family label | `unknown` |
| File name | `WindowsAraclari_v3.9.44.exe` |
| File type | `exe` |
| First seen | `2026-12-31 04:52:27` |
| Reporter | `KnownSpotter` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4ad2f8d2d90c5d2af473cc1c2694a865` |
| SHA-1 | `65dd1566c06fa4695f2265b44ab1a4e7e5d81b51` |
| SHA-256 | `8edd752e894fcd98e0d885e689e95da5c1538d910f70f76cdeb37c2a3cc76bc2` |
| SHA3-384 | `d891db58ad757d60c1ef086b00c5e6fc967c8b8349d188d58968aa8717e252e711fe18022d6fdb9d9632e1646e138d7f` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T14FA65B316EE44429F2B336306D3CE65999B9BD359930C0CEB29C694D1FB3AC1E961723` |
| SSDEEP | `196608:QudddagzUsiWh6XOfnbcaFg78MjobD9Y7coVfPahG6aK5ZEEWqjif9xzEGqT9Mv4:QudddagzUsiWh6XOfnbcaFg78MjobD9x` |
| ICON-DHASH | `f0d4e8cccce8d4f0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_8edd752e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8edd752e894fcd98e0d885e689e95da5c1538d910f70f76cdeb37c2a3cc76bc2"
    family = "unknown"
    file_name = "WindowsAraclari_v3.9.44.exe"
    file_type = "exe"
    first_seen = "2026-12-31 04:52:27"
  condition:
    hash.sha256(0, filesize) == "8edd752e894fcd98e0d885e689e95da5c1538d910f70f76cdeb37c2a3cc76bc2"
}
```

### Sample 34: `5c835f262ab559de`

| Field | Value |
|---|---|
| SHA-256 | `5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca` |
| Family label | `Mirai` |
| File name | `5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca` |
| File type | `elf` |
| First seen | `2026-12-31 04:42:55` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `60d66f244e7056a9c324f179ea1361b5` |
| SHA-1 | `0cdb0f5e705ff7c85993e3ce0a247c99588d95ca` |
| SHA-256 | `5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca` |
| SHA3-384 | `15d065e9c7edfc51f364c22c54c01656ca03dc713486e0981af118b0d268632b7c2a928bc933457ad95442413d55b9ee` |
| TLSH | `T161543A8AFD81AE25D5C1267BFE2F428A331317B8D2EB71129D145F2876CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_5c835f26
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca"
    family = "Mirai"
    file_name = "5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca"
    file_type = "elf"
    first_seen = "2026-12-31 04:42:55"
  condition:
    hash.sha256(0, filesize) == "5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca"
}
```

### Sample 35: `5b219c61082b75af`

| Field | Value |
|---|---|
| SHA-256 | `5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a` |
| Family label | `Mirai` |
| File name | `5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a` |
| File type | `elf` |
| First seen | `2026-12-31 04:42:31` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d0c39ae0fb2dab0a3e759a0eb210934` |
| SHA-1 | `cba882a50f101c20adc881e11d39028febd6da87` |
| SHA-256 | `5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a` |
| SHA3-384 | `31aedc4929c9736834dcd286a2607698ee1eb41bcd6efe4808d027f2dfaaac8e980090dc9c06ff718ddb6e7c03e1c5ae` |
| TLSH | `T17F643A8AFD81AE25D5C122BBFE2F428A331317B8D2EB71129D145F2476CA94F0F7A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJB:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_5b219c61
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a"
    family = "Mirai"
    file_name = "5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a"
    file_type = "elf"
    first_seen = "2026-12-31 04:42:31"
  condition:
    hash.sha256(0, filesize) == "5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a"
}
```

### Sample 36: `589e8334a8e6b7cd`

| Field | Value |
|---|---|
| SHA-256 | `589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac` |
| Family label | `Mirai` |
| File name | `589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac` |
| File type | `elf` |
| First seen | `2026-12-31 04:42:08` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `116ba5eac507df8fcacdd07ab776ea61` |
| SHA-1 | `bc577f9c48ee421e5502e5129afb75be65457a83` |
| SHA-256 | `589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac` |
| SHA3-384 | `6d573bc3b9fb090145173e93e5ed9cd0ddf72d4615d50e0691d0678d37acfbf07b17f92d69cff88e1b8330a25bb6eee2` |
| TLSH | `T180C1C6869F61E101C9CC137F9E3E458D3311B396D1DA35829E8E5F2CB28B64C6D76683` |
| SSDEEP | `96:ClcTnzSahljV7Xt+QAT9SKupvBoJdg5JPhzU8zyDZMO2zlWNMkrCMxZPTBd9ljTm:ClcTnOaDjV79bAT9SK0WIyDZA0LB9XYR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_589e8334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac"
    family = "Mirai"
    file_name = "589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac"
    file_type = "elf"
    first_seen = "2026-12-31 04:42:08"
  condition:
    hash.sha256(0, filesize) == "589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac"
}
```

### Sample 37: `16a9d6d5861929d3`

| Field | Value |
|---|---|
| SHA-256 | `16a9d6d5861929d370b4c2d37e4b27e8f019b860490e72d21c7cfe126341b542` |
| Family label | `unknown` |
| File name | `pool-agent-linux-amd64` |
| File type | `elf` |
| First seen | `2026-12-31 04:34:23` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a68dcc74706d752bab9874c1de73f572` |
| SHA-1 | `c013676acb7204f953be1680855ec1b5b139f984` |
| SHA-256 | `16a9d6d5861929d370b4c2d37e4b27e8f019b860490e72d21c7cfe126341b542` |
| SHA3-384 | `caeee90f3fc5176771fe93055c5a21ffa9715ba342833914796ac5833b9c21d366cb84791b79ac234fcf1bf27527fcf3` |
| TLSH | `T17C564B03ECA555E5C0AE92318A62D153BB71BC481B3123D73FA0F7286F76BD06AB9750` |
| TELFHASH | `t1ec226d7559bd34b4b2a9da207393b4b4963729a576f834f01427adc4efc1e805ce283b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:iwLRaMmbxvyrcuaKCvPLq0HoLrK9g0AGk9pmqnEGfV/Fpc/W0t3wOUgagLvT6HKe:iwsP9yEMmgVGcHEUtX0tdOksEW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_16a9d6d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16a9d6d5861929d370b4c2d37e4b27e8f019b860490e72d21c7cfe126341b542"
    family = "unknown"
    file_name = "pool-agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-31 04:34:23"
  condition:
    hash.sha256(0, filesize) == "16a9d6d5861929d370b4c2d37e4b27e8f019b860490e72d21c7cfe126341b542"
}
```

### Sample 38: `8c21d6bc44ea9a6e`

| Field | Value |
|---|---|
| SHA-256 | `8c21d6bc44ea9a6e76aa66a70f87edfd2acaa13947a08c133e7e27c26a9bd212` |
| Family label | `unknown` |
| File name | `8c21d6bc44ea9a6e.bin` |
| File type | `macho` |
| First seen | `2026-12-31 04:24:37` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `05d95b97b9ab6bccbc6326ebb4150042` |
| SHA-1 | `ca89b720b719f2d869c9af6f961b6bea318436b5` |
| SHA-256 | `8c21d6bc44ea9a6e76aa66a70f87edfd2acaa13947a08c133e7e27c26a9bd212` |
| SHA3-384 | `b6d820b762145a9a6bec674f73b5e3339db176cd112622317901b72e22d7e404b327248560813a5db9eb1201788823de` |
| TLSH | `T105F25F139B1C0A61C15C633C92BB1B026276F5D086C56B674B10C72CAFCA3C9BEB5D87` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMRAPlxkllLRgowjWaXLRgoz0MLAau:MGL7IKo4Gxcf/mJfzlilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_8c21d6bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c21d6bc44ea9a6e76aa66a70f87edfd2acaa13947a08c133e7e27c26a9bd212"
    family = "unknown"
    file_name = "8c21d6bc44ea9a6e.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:37"
  condition:
    hash.sha256(0, filesize) == "8c21d6bc44ea9a6e76aa66a70f87edfd2acaa13947a08c133e7e27c26a9bd212"
}
```

### Sample 39: `d08034a9fa5ac5fc`

| Field | Value |
|---|---|
| SHA-256 | `d08034a9fa5ac5fcd346d8cb4972037e5c99347963752451cc4851f5b5f51ae4` |
| Family label | `SNOWLIGHT` |
| File name | `d08034a9fa5ac5fc.bin` |
| File type | `macho` |
| First seen | `2026-12-31 04:24:30` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4780a17fd2c5e86cb639d69f87f81716` |
| SHA-1 | `07fac4891476d69580cd5ef3c9469ed836f08443` |
| SHA-256 | `d08034a9fa5ac5fcd346d8cb4972037e5c99347963752451cc4851f5b5f51ae4` |
| SHA3-384 | `6c6e2f1e6b8749ec28c3ece5cf4ba831f2aa2a1ec1bec5087e8c4da0bdba7da38763bc7b929f5436fbb37c02f06af8db` |
| TLSH | `T11FF263239B1C5922C44C623C82BB6742A23AF1E145D577774B04872DAFCA3C5B9E5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7tHF4z1dgngS6BndngN/4B0:RUdp8j3jvpWK7JFMdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_039_d08034a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d08034a9fa5ac5fcd346d8cb4972037e5c99347963752451cc4851f5b5f51ae4"
    family = "SNOWLIGHT"
    file_name = "d08034a9fa5ac5fc.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:30"
  condition:
    hash.sha256(0, filesize) == "d08034a9fa5ac5fcd346d8cb4972037e5c99347963752451cc4851f5b5f51ae4"
}
```

### Sample 40: `266af2ee6a99d7f3`

| Field | Value |
|---|---|
| SHA-256 | `266af2ee6a99d7f36f8a9f4a3ab2693fe12be02bc4858d5507f22b3fbbfe7e61` |
| Family label | `SNOWLIGHT` |
| File name | `266af2ee6a99d7f3.bin` |
| File type | `macho` |
| First seen | `2026-12-31 04:24:19` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c725b8b54c97710083b887756cd53b7` |
| SHA-1 | `3825ed9fe59cdcd2fb17d197feae97b215f2f43c` |
| SHA-256 | `266af2ee6a99d7f36f8a9f4a3ab2693fe12be02bc4858d5507f22b3fbbfe7e61` |
| SHA3-384 | `2e2f3c295b2aae51e69b55b29de41d5bb0aaecef4a67cb901737d46a67e09ef85726ec031cdbbc02ea8f99fed04ff1ef` |
| TLSH | `T1AAF263239B1C5922C88C663C42BB6742A23AF1E145D677774B00C72DAFCA3C5B9E5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7pHY4z1dgngS6BndngN/4B0:RUdp8j3jvpWK7tYMdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_040_266af2ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "266af2ee6a99d7f36f8a9f4a3ab2693fe12be02bc4858d5507f22b3fbbfe7e61"
    family = "SNOWLIGHT"
    file_name = "266af2ee6a99d7f3.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:19"
  condition:
    hash.sha256(0, filesize) == "266af2ee6a99d7f36f8a9f4a3ab2693fe12be02bc4858d5507f22b3fbbfe7e61"
}
```

### Sample 41: `9e87b4258b7922a1`

| Field | Value |
|---|---|
| SHA-256 | `9e87b4258b7922a1a645d2899b34962892845fdf65598c73d69c36be70e5def4` |
| Family label | `SNOWLIGHT` |
| File name | `9e87b4258b7922a1.bin` |
| File type | `macho` |
| First seen | `2026-12-31 04:24:13` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d1387cc2b3daf96034817b5d2ace2e2` |
| SHA-1 | `aff8cce90774c043d2c182360c2d2e9b6e96e99f` |
| SHA-256 | `9e87b4258b7922a1a645d2899b34962892845fdf65598c73d69c36be70e5def4` |
| SHA3-384 | `2cb8b17b93c75fe3275bcff6e767b8c3ebe56deccc3480d8394dc0fd341e84e3062c6d1996786755fdf378f7e6fd3b68` |
| TLSH | `T138E24E43675C5929D05D83BA22FB5B976609F8B009D45B432F90DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEn5DbDP67li97WsCqwYjqclS06W1YbqclSl:GI2n5DbDycwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_041_9e87b425
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e87b4258b7922a1a645d2899b34962892845fdf65598c73d69c36be70e5def4"
    family = "SNOWLIGHT"
    file_name = "9e87b4258b7922a1.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:13"
  condition:
    hash.sha256(0, filesize) == "9e87b4258b7922a1a645d2899b34962892845fdf65598c73d69c36be70e5def4"
}
```

### Sample 42: `e1c913a8eb4cb67b`

| Field | Value |
|---|---|
| SHA-256 | `e1c913a8eb4cb67ba7b6a246611b8a792b99d3e2f62d8f84ca3c2a0cb3f1dff7` |
| Family label | `SNOWLIGHT` |
| File name | `e1c913a8eb4cb67b.bin` |
| File type | `macho` |
| First seen | `2026-12-31 04:24:06` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dbeed3f84fdf132bd4ec132f93496e27` |
| SHA-1 | `0a1ff797dd7e745c8448c6ce31dcedf0a14d88c7` |
| SHA-256 | `e1c913a8eb4cb67ba7b6a246611b8a792b99d3e2f62d8f84ca3c2a0cb3f1dff7` |
| SHA3-384 | `526e0645fad90ea83ed263f0c1b34cb4572c203e974bdcceadcdfecbb9e8d8653547e957aad689167e5d5b718a711eb8` |
| TLSH | `T173E24E43675C5929D05D83FA22FB5B976609F8A009D45B432F50DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEq5DbDP67li97WsCXFwYjqclS06W1YbqclSl:GI2q5DbDyJFwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_042_e1c913a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1c913a8eb4cb67ba7b6a246611b8a792b99d3e2f62d8f84ca3c2a0cb3f1dff7"
    family = "SNOWLIGHT"
    file_name = "e1c913a8eb4cb67b.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:06"
  condition:
    hash.sha256(0, filesize) == "e1c913a8eb4cb67ba7b6a246611b8a792b99d3e2f62d8f84ca3c2a0cb3f1dff7"
}
```

### Sample 43: `525042c924209379`

| Field | Value |
|---|---|
| SHA-256 | `525042c924209379a398471c3dd114d10b2986a63bb886a32274a6ec9fb3eebf` |
| Family label | `unknown` |
| File name | `525042c924209379.bin` |
| File type | `elf` |
| First seen | `2026-12-31 04:23:58` |
| Reporter | `Tuxxin` |
| Tags | `elf, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4487172ea805ebbcf05bf1d9d9e4c97` |
| SHA-1 | `cca6dcabe2ebb7a668b9da89c546de3f60f5faaa` |
| SHA-256 | `525042c924209379a398471c3dd114d10b2986a63bb886a32274a6ec9fb3eebf` |
| SHA3-384 | `640e14e883365070a3c9575e70f191bd3a3efd237b39d6f28c8844bfacc873604fe45d2264cc6944bf3699e1f985cc50` |
| TLSH | `T121E17117E2E2CD32D8D4177E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3UJheuhiC5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbkJhA8Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_525042c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "525042c924209379a398471c3dd114d10b2986a63bb886a32274a6ec9fb3eebf"
    family = "unknown"
    file_name = "525042c924209379.bin"
    file_type = "elf"
    first_seen = "2026-12-31 04:23:58"
  condition:
    hash.sha256(0, filesize) == "525042c924209379a398471c3dd114d10b2986a63bb886a32274a6ec9fb3eebf"
}
```

### Sample 44: `aca00ea279f9d0cf`

| Field | Value |
|---|---|
| SHA-256 | `aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f` |
| Family label | `Mirai` |
| File name | `aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f` |
| File type | `elf` |
| First seen | `2026-12-31 04:13:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `880c499f641bd37e59401e09087035d4` |
| SHA-1 | `dbe4cd8142d6877197ebe44097bb36a07b33186f` |
| SHA-256 | `aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f` |
| SHA3-384 | `391c775737fe2faabc4935cc57a66b72581ac309457f527f0b566fcfdc4f929cf4bb8f865e4db5f941b0189d5c3f2c95` |
| TLSH | `T1DCE3199EFD81AE6546C127BBFE2E418A331317B4D2EB71129D141F2876CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtG:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRe` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_aca00ea2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f"
    family = "Mirai"
    file_name = "aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f"
    file_type = "elf"
    first_seen = "2026-12-31 04:13:20"
  condition:
    hash.sha256(0, filesize) == "aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f"
}
```

### Sample 45: `5e9568101c86fc74`

| Field | Value |
|---|---|
| SHA-256 | `5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b` |
| Family label | `Mirai` |
| File name | `5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b` |
| File type | `elf` |
| First seen | `2026-12-31 04:13:04` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9fb2eeec67c71ed35a457cf3540c5f0` |
| SHA-1 | `10e2d8fd29b965934ead58758fc92fd510399fab` |
| SHA-256 | `5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b` |
| SHA3-384 | `ca7dcaf546c9aa64277b686f16eacf44fd87f13eb64eb5ffaff739e0000da67c4157d52ad255e7cfa17f727fb6104734` |
| TLSH | `T1C244398AFD80AF25D5C5227BFE2F428A331317B8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_5e956810
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b"
    family = "Mirai"
    file_name = "5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b"
    file_type = "elf"
    first_seen = "2026-12-31 04:13:04"
  condition:
    hash.sha256(0, filesize) == "5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b"
}
```

### Sample 46: `5db297c027910ec1`

| Field | Value |
|---|---|
| SHA-256 | `5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e` |
| Family label | `Mirai` |
| File name | `5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e` |
| File type | `elf` |
| First seen | `2026-12-31 04:12:08` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de053e1718ac6334303e0a078de76f3d` |
| SHA-1 | `de20cedc49d5ce08a5e32e0cba420257ba3b2043` |
| SHA-256 | `5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e` |
| SHA3-384 | `054c444b425492656c72d588f21d745dd5510e31100f5abe84f5d13f3b53be73b0efa13df511578e804f46716963f4a7` |
| TLSH | `T19F44398AFD80AF25D5C5227BFE2F428A331317B8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_5db297c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e"
    family = "Mirai"
    file_name = "5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e"
    file_type = "elf"
    first_seen = "2026-12-31 04:12:08"
  condition:
    hash.sha256(0, filesize) == "5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e"
}
```

### Sample 47: `1ec1a3c182d1b6c2`

| Field | Value |
|---|---|
| SHA-256 | `1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c` |
| Family label | `Mirai` |
| File name | `1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c` |
| File type | `elf` |
| First seen | `2026-12-31 04:11:30` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4f18b47bdb53f8074b75e82539a8b18` |
| SHA-1 | `4bbfdb7f12e601c90f594ba60059e56a4d79601e` |
| SHA-256 | `1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c` |
| SHA3-384 | `4b7a0c9da549a7e4e997d7ffee51625814d214f0022313f12ca842d850ce5572a5c88b8340dc6fce85af87416e242d29` |
| TLSH | `T117342A8AFC81AF65D5D422BBFE2E428A331317B8D2EA71129D145F2477CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOd:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_1ec1a3c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c"
    family = "Mirai"
    file_name = "1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c"
    file_type = "elf"
    first_seen = "2026-12-31 04:11:30"
  condition:
    hash.sha256(0, filesize) == "1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c"
}
```

### Sample 48: `0d5263c5c06d917f`

| Field | Value |
|---|---|
| SHA-256 | `0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35` |
| Family label | `Mozi` |
| File name | `0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35` |
| File type | `elf` |
| First seen | `2026-12-31 04:11:04` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, Mozi, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94fc852429abc92c158379508e8de462` |
| SHA-1 | `cb81b9b0b7421af732d350980fe3b5640f978700` |
| SHA-256 | `0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35` |
| SHA3-384 | `5a4d09add2f126e5853d33ba5907ca10db0fc3d668420f7fbcfd410568b4497463bca6e08676ec230e404b5f4ffbf319` |
| TLSH | `T140B2F781AC8285628AD813BFF93D41CD3312B3B6D1CE7162DD465F18B7C994F0DA7A92` |
| SSDEEP | `768:CMn1EjZA//+1vTRfRiOC7wYqT4JqsWA3B5d7U:CMn12A//SrRftY97WARbU` |

#### Technical Assessment

- The sample is tracked as `Mozi` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mozi_048_0d5263c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35"
    family = "Mozi"
    file_name = "0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35"
    file_type = "elf"
    first_seen = "2026-12-31 04:11:04"
  condition:
    hash.sha256(0, filesize) == "0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35"
}
```

### Sample 49: `0b9ba90d58881bcd`

| Field | Value |
|---|---|
| SHA-256 | `0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152` |
| Family label | `Mirai` |
| File name | `0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152` |
| File type | `elf` |
| First seen | `2026-12-31 04:10:41` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `21a0608a46c4218439d98abf5fe997c2` |
| SHA-1 | `a6e5e25759391da3f5bb3c5c1dbf442d3ff7290a` |
| SHA-256 | `0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152` |
| SHA3-384 | `9ebdbc62e636df59a6225934c66b3a8bd82ba8695f363f5532621658d1f77c420e6781a24fbe38ebc48a81ee91a3d757` |
| TLSH | `T1F8E3198FFD819E6546C127BBFE2E418A331327B4D2EB71029D141F2876CA94F0E76552` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabZ:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_0b9ba90d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152"
    family = "Mirai"
    file_name = "0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152"
    file_type = "elf"
    first_seen = "2026-12-31 04:10:41"
  condition:
    hash.sha256(0, filesize) == "0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152"
}
```

### Sample 50: `888de217fefd4338`

| Field | Value |
|---|---|
| SHA-256 | `888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074` |
| Family label | `Mirai` |
| File name | `888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074` |
| File type | `elf` |
| First seen | `2026-12-31 03:56:46` |
| Reporter | `adliwahid` |
| Tags | `Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e6149b2ecd2db198969a8b3429ef3fd` |
| SHA-1 | `5f41a3aadf21cf9a788094fc6002585758f3d134` |
| SHA-256 | `888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074` |
| SHA3-384 | `ece97e79928a0cd30718ae96c6dad354884e9c3b3e3ec5a8ad5351ffedc2732e5a81cbd9dc4c04e3dcae5a9cfcac0921` |
| TLSH | `T1A0E34B46E7808B13C0D61775B6DF424533239B64E3DB73068928AFB43F867AE4E27645` |
| TELFHASH | `t15921bb32573146196a62dd64dded57f2112887232788af33cf26c4cc641a099fa3ac4f` |
| SSDEEP | `3072:ODHc87uIefYWNTttZCsbmYa2zkBD1Sox55+Gz93HXA40M/9pcZ:OD887uIegWNTPZCsCYawkBD1Sc5bxHXM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_888de217
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074"
    family = "Mirai"
    file_name = "888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074"
    file_type = "elf"
    first_seen = "2026-12-31 03:56:46"
  condition:
    hash.sha256(0, filesize) == "888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074"
}
```

### Sample 51: `a527d434cc1e8be2`

| Field | Value |
|---|---|
| SHA-256 | `a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4` |
| Family label | `Mirai` |
| File name | `a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4` |
| File type | `elf` |
| First seen | `2026-12-31 03:42:41` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `437efcd31fb659a221ce99e8225d1787` |
| SHA-1 | `20234403eafc5d59fb11c84d7a7f25cdbb938953` |
| SHA-256 | `a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4` |
| SHA3-384 | `b5bc8997c97541588a8d02abccba08c4791ea6dc9d4a8ae88d8246f1dade3f47090afd2b43e046efbac8fc22dee43ae2` |
| TLSH | `T18944398AFD80AF25D5C526BBFE2F428A331317B8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJq:T2s/bW+UmJqBxAuaPRhVabEDSDP99zB2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_a527d434
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4"
    family = "Mirai"
    file_name = "a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4"
    file_type = "elf"
    first_seen = "2026-12-31 03:42:41"
  condition:
    hash.sha256(0, filesize) == "a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4"
}
```

### Sample 52: `77ba7d5b76a85d76`

| Field | Value |
|---|---|
| SHA-256 | `77ba7d5b76a85d76d8df2ed619a9c132b1d2f1b20dcf614db17b3eb360ea73cd` |
| Family label | `unknown` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-31 03:42:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bae4af88e8fe84293e0c179e34986650` |
| SHA-1 | `95259c673bd78d230e307ca07fd91be926df2175` |
| SHA-256 | `77ba7d5b76a85d76d8df2ed619a9c132b1d2f1b20dcf614db17b3eb360ea73cd` |
| SHA3-384 | `a73a1cb227261d93dee44e4d821836c3f82f0e2a39e38cb4d1ab26aa59a89c24cf5c21c59bef177ba879d2ef59b68b6c` |
| TLSH | `T163642363329E39253C096C3F6E8AE87FDC909DB95C461220A43B5D53F926F86DA08D5C` |
| SSDEEP | `6144:sD5bByo4imZxM//TRYth0//DNLLhuEaZv3++AY8ZGyWlaEx8:sD5Byo4iYxw7athQEv3++j8MyWYEa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_77ba7d5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77ba7d5b76a85d76d8df2ed619a9c132b1d2f1b20dcf614db17b3eb360ea73cd"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-31 03:42:03"
  condition:
    hash.sha256(0, filesize) == "77ba7d5b76a85d76d8df2ed619a9c132b1d2f1b20dcf614db17b3eb360ea73cd"
}
```

### Sample 53: `6b60a5ead0c8375e`

| Field | Value |
|---|---|
| SHA-256 | `6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f` |
| Family label | `Mirai` |
| File name | `6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f` |
| File type | `elf` |
| First seen | `2026-12-31 03:42:02` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1cf0a8b601b2119346a119029050412e` |
| SHA-1 | `9734d80d56a43426f0d4cb887ea1a736c5036c49` |
| SHA-256 | `6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f` |
| SHA3-384 | `249e1bc7643ea5af60076ec6c80e971b2b6032dd3e35cbe04a196b82dee370f4480bf848f80adf52eff0610165f3af2b` |
| TLSH | `T13024198AFC81AF5595C127BBFE2E418A331317B8E2EE71129D145F2477CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqO:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_6b60a5ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f"
    family = "Mirai"
    file_name = "6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f"
    file_type = "elf"
    first_seen = "2026-12-31 03:42:02"
  condition:
    hash.sha256(0, filesize) == "6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f"
}
```

### Sample 54: `0df667817dd63828`

| Field | Value |
|---|---|
| SHA-256 | `0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940` |
| Family label | `Mirai` |
| File name | `0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940` |
| File type | `elf` |
| First seen | `2026-12-31 03:41:10` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cca5b1c73935dc886084efeb09d8f692` |
| SHA-1 | `c9f158e80293ffec5a55262fa8f66a2a55d77f62` |
| SHA-256 | `0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940` |
| SHA3-384 | `b0de6533703edfd5c6f7e8caefe05fdb15262aceab4e434b90633e2434ba22b66e2393a17f2da171e14835c84f244d20` |
| TLSH | `T1C244398AFD80AF25D5C5227BFE2F428A331317B8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_0df66781
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940"
    family = "Mirai"
    file_name = "0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940"
    file_type = "elf"
    first_seen = "2026-12-31 03:41:10"
  condition:
    hash.sha256(0, filesize) == "0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940"
}
```

### Sample 55: `0d24f07b6db482f5`

| Field | Value |
|---|---|
| SHA-256 | `0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990` |
| Family label | `Mirai` |
| File name | `0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990` |
| File type | `elf` |
| First seen | `2026-12-31 03:40:46` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ac784d85ca947c1247121cf8fb7b6931` |
| SHA-1 | `a22ac9ca91f89cf3f1fba4e094dff1cdbf2d73ab` |
| SHA-256 | `0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990` |
| SHA3-384 | `419eff33bc21844058e4f22aa230aae37200555e915217ae317eaa60f670a89c35c4e502f65198cc41e08bf4e3b5ca70` |
| TLSH | `T13424298AFC81AF5596C526BBFE2E418A331317B8D2EE71129D145F2473CA94F0F3A502` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqq2:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_0d24f07b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990"
    family = "Mirai"
    file_name = "0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990"
    file_type = "elf"
    first_seen = "2026-12-31 03:40:46"
  condition:
    hash.sha256(0, filesize) == "0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990"
}
```

### Sample 56: `1c89aad7740f9d49`

| Field | Value |
|---|---|
| SHA-256 | `1c89aad7740f9d49c06870de6890ea667f0d60722549e37b312acce47ad21774` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:40:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `396583952b9a072aa9b1df7db7c06869` |
| SHA-1 | `91fdb0df864afd3a13e5ec0448f3f7e4748c97e9` |
| SHA-256 | `1c89aad7740f9d49c06870de6890ea667f0d60722549e37b312acce47ad21774` |
| SHA3-384 | `fd58e70a18549932ab848978fbfd95100fe66e472e14ff7dfb3400fd1e42b3d4ce49523a359dc5759b31fdfde61bd75b` |
| TLSH | `T10F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS4:SDjxB4m5n8XlaPWi+d+a4TjxQP4O` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_056_1c89aad7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c89aad7740f9d49c06870de6890ea667f0d60722549e37b312acce47ad21774"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:40:06"
  condition:
    hash.sha256(0, filesize) == "1c89aad7740f9d49c06870de6890ea667f0d60722549e37b312acce47ad21774"
}
```

### Sample 57: `26fd67e63e39cce6`

| Field | Value |
|---|---|
| SHA-256 | `26fd67e63e39cce6b0d7e26b4f009bf0756d58d65814dabf8d225d1aa7d488d3` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:39:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8f3ffd36947e784adfb9d8967dcde618` |
| SHA-1 | `3eca3b48673bbd2364254fd20d03c14ef32c590e` |
| SHA-256 | `26fd67e63e39cce6b0d7e26b4f009bf0756d58d65814dabf8d225d1aa7d488d3` |
| SHA3-384 | `c67218d0b9a24cdde01bedf2e409a27e508c403d8ee7fbeac0414b821998dbbc0ce7a6af973081d51ace6dc02026c68d` |
| TLSH | `T12B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSy:SDjxB4m5n8XlaPWi+d+a4TjxQP4I` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_057_26fd67e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "26fd67e63e39cce6b0d7e26b4f009bf0756d58d65814dabf8d225d1aa7d488d3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:39:04"
  condition:
    hash.sha256(0, filesize) == "26fd67e63e39cce6b0d7e26b4f009bf0756d58d65814dabf8d225d1aa7d488d3"
}
```

### Sample 58: `f77c0a35077cb3ff`

| Field | Value |
|---|---|
| SHA-256 | `f77c0a35077cb3ffabb44ecd858501ce86a1974e30a8bd6878df0f8f85ee77ab` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:38:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2ba34e2c23ef075b5096f6a251143ccb` |
| SHA-1 | `d943ede97858e9d33d0eea8e2216d4e1cd6573f1` |
| SHA-256 | `f77c0a35077cb3ffabb44ecd858501ce86a1974e30a8bd6878df0f8f85ee77ab` |
| SHA3-384 | `67d6c1b3416e8ff8e6b49d9ef40cec6a2b78f0c2028a0ce4b5d2e9f2eee7d3bb0795c715fd3ef2fd78a3b970fd30ae1a` |
| TLSH | `T18195B564EECF10F6F9035D7151AFB23F663226058738EAD7D7801E42E62BAE6143611E` |
| TELFHASH | `t19ab2ccb3059da8dca7f08405566f7610cae6e03326f078715df7b8c1a672e536b3a878` |
| SSDEEP | `24576:o2C/WwWMkFxLU3i61wyECOmhLXxnr8m5WaMTRlpOPpXbUSR05C9yNRDFmtbJMIJN:oPdizV0J2MBbbUst5rXStsfrFxz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_f77c0a35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f77c0a35077cb3ffabb44ecd858501ce86a1974e30a8bd6878df0f8f85ee77ab"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:38:04"
  condition:
    hash.sha256(0, filesize) == "f77c0a35077cb3ffabb44ecd858501ce86a1974e30a8bd6878df0f8f85ee77ab"
}
```

### Sample 59: `972657aa78b0f50c`

| Field | Value |
|---|---|
| SHA-256 | `972657aa78b0f50c1eb34ed814036e6d727c1b81d15bce41314255e5e05e1b5a` |
| Family label | `unknown` |
| File name | `8yi6vx.exe` |
| File type | `exe` |
| First seen | `2026-12-31 03:36:59` |
| Reporter | `KnownSpotter` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea574930cdc190822272221538acafbf` |
| SHA-1 | `35bd75472f40519e6edd1837ea64e060834520e2` |
| SHA-256 | `972657aa78b0f50c1eb34ed814036e6d727c1b81d15bce41314255e5e05e1b5a` |
| SHA3-384 | `24624d7a707291595adf9406ece55907523eab1874caf925fdd601b3e0dd6cf5bf3299d9d1ad361abb39a20d2c09f2c0` |
| IMPHASH | `46ce5c12b293febbeb513b196aa7f843` |
| TLSH | `T10CA733EEE7B51ABFC05B6974CFE315571509E0C8317B825060A2CEF81FF08A16E6B496` |
| SSDEEP | `786432:GJWYraFNb/nN7uRkqYtd34oVKN/jM2iYrC7O/0bRxzuZTGOVHm3tJ:GJWiCoqf3tKjiYroXzkGRdJ` |
| ICON-DHASH | `d017b2aae996ccd4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_972657aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "972657aa78b0f50c1eb34ed814036e6d727c1b81d15bce41314255e5e05e1b5a"
    family = "unknown"
    file_name = "8yi6vx.exe"
    file_type = "exe"
    first_seen = "2026-12-31 03:36:59"
  condition:
    hash.sha256(0, filesize) == "972657aa78b0f50c1eb34ed814036e6d727c1b81d15bce41314255e5e05e1b5a"
}
```

### Sample 60: `9419e64f9798c6b3`

| Field | Value |
|---|---|
| SHA-256 | `9419e64f9798c6b31c7255bc406b31c2270a3d33cfea3aed58a57b25833f4b6d` |
| Family label | `Mirai` |
| File name | `nklmips` |
| File type | `elf` |
| First seen | `2026-12-31 03:35:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ffcdabae363882234210c09efccd206c` |
| SHA-1 | `19a2d54f9ab6072063f3916e47c38d7c155c5f06` |
| SHA-256 | `9419e64f9798c6b31c7255bc406b31c2270a3d33cfea3aed58a57b25833f4b6d` |
| SHA3-384 | `6fc4b722da1d2b170a246e1142699cfcd97753fd96c1524bb4d8677a455839539ae08e1d768075353bfad472e45c3be3` |
| TLSH | `T1C9E3D95B7E219FADF36883354BB78A30A75933D627E1D541D5ACD6001E2038D682FFA8` |
| TELFHASH | `t14c219f4c497823f0a7755c9e5bedff76e59030cb06226e3b8e11e8adaa6cc428d00c1c` |
| SSDEEP | `3072:jE0c8AjMCIsrhwaTyeswEvznX6wuC52RGPB3M4u:jwhu9bnX6Kueq4u` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_9419e64f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9419e64f9798c6b31c7255bc406b31c2270a3d33cfea3aed58a57b25833f4b6d"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-31 03:35:06"
  condition:
    hash.sha256(0, filesize) == "9419e64f9798c6b31c7255bc406b31c2270a3d33cfea3aed58a57b25833f4b6d"
}
```

### Sample 61: `f3935e2ecb717da5`

| Field | Value |
|---|---|
| SHA-256 | `f3935e2ecb717da5d6ca05a19ffdd11598d0c15cb84420eeda9aad4b4abff644` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:35:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82c8919b92e36c60a0b6bf6c374c4a28` |
| SHA-1 | `1fcdb660894f79dc5d7a33aeccde95692b1b12e6` |
| SHA-256 | `f3935e2ecb717da5d6ca05a19ffdd11598d0c15cb84420eeda9aad4b4abff644` |
| SHA3-384 | `377e5969c7bd4bc9c39be7572a900989648ba9647d01163f270717dbf36a507d1aff87cb8a6284c4a783fd76413713ee` |
| TLSH | `T1F9155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8Mpl6:qmShf4OTjMgXSJhBXEsVrmz9MOup1Kh5` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_061_f3935e2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3935e2ecb717da5d6ca05a19ffdd11598d0c15cb84420eeda9aad4b4abff644"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:35:04"
  condition:
    hash.sha256(0, filesize) == "f3935e2ecb717da5d6ca05a19ffdd11598d0c15cb84420eeda9aad4b4abff644"
}
```

### Sample 62: `85e3b185456e71f7`

| Field | Value |
|---|---|
| SHA-256 | `85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34` |
| Family label | `unknown` |
| File name | `85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34.exe` |
| File type | `exe` |
| First seen | `2026-12-31 03:32:51` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6760ed1b4ba0b30ae0c960cbc3f5910f` |
| SHA-1 | `ecb1339b9c123c40d50d283d8f8c71a85883f632` |
| SHA-256 | `85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34` |
| SHA3-384 | `62bf51f74086df85ca0eab744b9aba8b120f92b85680e896d573be78226df0c6971cdedcc4f8bc68d368cb98c1a97aa0` |
| IMPHASH | `62ae046939cf3e47c5fc078d70db93a0` |
| TLSH | `T137868D07BF451565C08FC470C24BC6235E2138CB1A7AB66F8AD65A2A3F797F45F2EA04` |
| SSDEEP | `49152:6hkJg1BhXUQs8RNeTSH7tcztRZ1q5m+t7qRpRI3a09vkZJGHNBe80VboUBob2j6U:kwBI1tUpOv6GNdXV4i9WEnrs` |
| ICON-DHASH | `c018cccc4cece400` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_85e3b185
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34"
    family = "unknown"
    file_name = "85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34.exe"
    file_type = "exe"
    first_seen = "2026-12-31 03:32:51"
  condition:
    hash.sha256(0, filesize) == "85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34"
}
```

### Sample 63: `6dbc4a5e8a211669`

| Field | Value |
|---|---|
| SHA-256 | `6dbc4a5e8a211669ddcf575e02d60da07089beb0d958cbe56790463d98cd4b33` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-31 03:30:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1d48f9d34108e677fc0407f756419e83` |
| SHA-1 | `3a6e4229ff054924113d1813c997811ea63c633e` |
| SHA-256 | `6dbc4a5e8a211669ddcf575e02d60da07089beb0d958cbe56790463d98cd4b33` |
| SHA3-384 | `b8fa6ae754222649168a64943e315be04279d9288ad4f3caea7c965224bc83d613dfff140530cfe281df13e207995329` |
| TLSH | `T1A9C32A85FC619A22CBD636B7FF6D838D771717A8D3E932028E156F20239B8560B7B501` |
| TELFHASH | `t1b3417439ff482b9c2be1856492ddd0369be971e837353505d9a9ab4f4742ec0f02d41e` |
| SSDEEP | `3072:Tm4sQ6rDK2jUMgl3sG+sdQfWq4nX0p/kZYygTgBvS1I:Tms6reoUMgmzWtnEuCygUw1I` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_6dbc4a5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6dbc4a5e8a211669ddcf575e02d60da07089beb0d958cbe56790463d98cd4b33"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-31 03:30:06"
  condition:
    hash.sha256(0, filesize) == "6dbc4a5e8a211669ddcf575e02d60da07089beb0d958cbe56790463d98cd4b33"
}
```

### Sample 64: `8d00f3aa5849b8ce`

| Field | Value |
|---|---|
| SHA-256 | `8d00f3aa5849b8ceb37910a2bce42492eff6a63891eca0c452ad2be8babdfd5a` |
| Family label | `unknown` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-31 03:29:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3aec11ab054e9074a1955e8bd0ab25f` |
| SHA-1 | `e40b908e0fa80c7f3a8ff24286469b1ec9ddba34` |
| SHA-256 | `8d00f3aa5849b8ceb37910a2bce42492eff6a63891eca0c452ad2be8babdfd5a` |
| SHA3-384 | `bdf945bd7f315e94ee2cd418127e7276caaa68016d69fe113a8251deec7289e4013bdf9317370b13b03e89c73e5d2a09` |
| TLSH | `T135F573186CC83FF6C46C9FB8A4EEC96321A02A1445F5897951A5DEC5BC4A2787F87CCC` |
| SSDEEP | `24576:2oYScIgOEFpiXDeD3S7oGxo3jVM6OJaeav7iCp61RO+tIa6GmHWSmF1rzabD2m7h:2yUQ6OJ2TqNi2Sm7rzjy7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_8d00f3aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d00f3aa5849b8ceb37910a2bce42492eff6a63891eca0c452ad2be8babdfd5a"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-31 03:29:06"
  condition:
    hash.sha256(0, filesize) == "8d00f3aa5849b8ceb37910a2bce42492eff6a63891eca0c452ad2be8babdfd5a"
}
```

### Sample 65: `2266f6882fd6504f`

| Field | Value |
|---|---|
| SHA-256 | `2266f6882fd6504fcfaa1ec5027388711f6dffbbe4dc59e2056fa51a25a91695` |
| Family label | `unknown` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-31 03:28:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3bf4f9115fe78e072804077aabb1b6d` |
| SHA-1 | `35231b3d70caab27a322a214018442bbc5ca4a8f` |
| SHA-256 | `2266f6882fd6504fcfaa1ec5027388711f6dffbbe4dc59e2056fa51a25a91695` |
| SHA3-384 | `9cc6f0564f61d3e990606897cca3dbe4b89a4af3b4571585bf17e3b205f177ce6fed067d0870ca626e7f6be7606a8f0f` |
| TLSH | `T181943A4DAEB98F20C7A507FF8BF8224851617A0375DF8705D23AA7B4E848DD4EC489D6` |
| SSDEEP | `12288:9e5DhtUPcj6FTm36+vKJJvIKTmFPlmnOha:so66FTm36+CHHnOk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_2266f688
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2266f6882fd6504fcfaa1ec5027388711f6dffbbe4dc59e2056fa51a25a91695"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-31 03:28:06"
  condition:
    hash.sha256(0, filesize) == "2266f6882fd6504fcfaa1ec5027388711f6dffbbe4dc59e2056fa51a25a91695"
}
```

### Sample 66: `3c866bd2d06d9cfc`

| Field | Value |
|---|---|
| SHA-256 | `3c866bd2d06d9cfcc96cb971cfce53528bb83b5545ba95f26da19515aabc19c6` |
| Family label | `Mirai` |
| File name | `nklarm7` |
| File type | `elf` |
| First seen | `2026-12-31 03:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40af8de2e817640be4364f2fa153fa52` |
| SHA-1 | `34843d28950cc49e429faf7e81972cf40051f23b` |
| SHA-256 | `3c866bd2d06d9cfcc96cb971cfce53528bb83b5545ba95f26da19515aabc19c6` |
| SHA3-384 | `840dc000e275d21ab6cf6b544564d62ee43488adf7fbdbbe4033535065b594f8b37a7e59737b24c1ccc5ae882f4fdd5a` |
| TLSH | `T166D3185ABC80AF11D5D535BAFF1E528A33231BBCE3EA71029D146B20238B95B0F7B545` |
| TELFHASH | `t19a31e222bd180ecc93d8c25882dd50676ab934fa6b263851963e5b9f4a42cd17115136` |
| SSDEEP | `3072:dI2mexMzpSHsZQp9E9dM/4WUJ2oGka9NjrRBRlwdAdoh0ws:dayBp9E9dMjMB5a9NjrRBToAJws` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_3c866bd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c866bd2d06d9cfcc96cb971cfce53528bb83b5545ba95f26da19515aabc19c6"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-31 03:28:04"
  condition:
    hash.sha256(0, filesize) == "3c866bd2d06d9cfcc96cb971cfce53528bb83b5545ba95f26da19515aabc19c6"
}
```

### Sample 67: `283ec74f748ae4cf`

| Field | Value |
|---|---|
| SHA-256 | `283ec74f748ae4cfed96bba0e3e76cd01e2bd90f3cdc4229317333881f8eaf6b` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:21:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a9af9c8dafaae323fdee16d71eb4a3b3` |
| SHA-1 | `5b4cfaa717043f869529a04165eb7d3d475530c1` |
| SHA-256 | `283ec74f748ae4cfed96bba0e3e76cd01e2bd90f3cdc4229317333881f8eaf6b` |
| SHA3-384 | `0a492ce6910a4bccc3e8c67320dac3b2e8485e21ccdd3e68bec006e3f255b91009ceb1a8fd666242d134455459780891` |
| TLSH | `T1F7B43A4DAEB8CF20C7A407FF8BF8260852617A0365DF9745D236A778E858DD4EC049E6` |
| SSDEEP | `12288:nemoAXHjwLAo+lh+9AZvdMwpbrQRWr2/hw+U:8KDuAmAQS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_283ec74f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "283ec74f748ae4cfed96bba0e3e76cd01e2bd90f3cdc4229317333881f8eaf6b"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:21:07"
  condition:
    hash.sha256(0, filesize) == "283ec74f748ae4cfed96bba0e3e76cd01e2bd90f3cdc4229317333881f8eaf6b"
}
```

### Sample 68: `5a94c55bd4ac6be4`

| Field | Value |
|---|---|
| SHA-256 | `5a94c55bd4ac6be41708eac161a5db380fa88fc5cef85a77a31111c6ddb92a27` |
| Family label | `Mirai` |
| File name | `bot.arm7` |
| File type | `elf` |
| First seen | `2026-12-31 03:21:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7ee3fac4b8e982e61b0b0cc79683e54` |
| SHA-1 | `cb9c529c56f88b468f472ec8564cc8a2beb59bf8` |
| SHA-256 | `5a94c55bd4ac6be41708eac161a5db380fa88fc5cef85a77a31111c6ddb92a27` |
| SHA3-384 | `86a3c41e99f091eed8f6f587af59fec53dfbb25d580ec55d855ea279581f848d4964dbdb17c4f9f36da03bdfc9af3b29` |
| TLSH | `T1C3F44A55F8C09F62C6D52576F69E82AC3323477DC6D6F30689184B383B978AF0B3A641` |
| TELFHASH | `t1f11188318720a62346a1de8898eea3b6552dc99f6b0cfc33e831440c31060ede637c5f` |
| SSDEEP | `12288:qvsVMeateS0XfOy2+g2oBxeJj0HSua0BbLXqOy7C6pRIxA2+SSN3VJSm34k:8w8Bmp0BbLXVO2NSN3bSm34` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_5a94c55b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a94c55bd4ac6be41708eac161a5db380fa88fc5cef85a77a31111c6ddb92a27"
    family = "Mirai"
    file_name = "bot.arm7"
    file_type = "elf"
    first_seen = "2026-12-31 03:21:04"
  condition:
    hash.sha256(0, filesize) == "5a94c55bd4ac6be41708eac161a5db380fa88fc5cef85a77a31111c6ddb92a27"
}
```

### Sample 69: `23a6a7e8746dff59`

| Field | Value |
|---|---|
| SHA-256 | `23a6a7e8746dff59db57405edad661a03e24730683a37d188c8e064c1b4e1914` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-31 03:19:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af31d52a53caf0ad35b7f721c1c907e0` |
| SHA-1 | `40441050ac0538864d772e13644fa6f8c89eaf53` |
| SHA-256 | `23a6a7e8746dff59db57405edad661a03e24730683a37d188c8e064c1b4e1914` |
| SHA3-384 | `20b88eb94f26dad3168a430e07279d7d97f5d370bd472700b0e6f877444b6f4867ae4d90bae6f8036e61542c2a6ba0af` |
| TLSH | `T1BAC32B81FC619A22CBD63AB7FF6D828D371717B8D3E971028D15AF20239B8560E3B511` |
| SSDEEP | `3072:MD/scrU+mMjUMgTbp4fuscalHYmcGTYpknP2CqI:MDkcrUDiUMgyfJl4W8pkPlqI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_23a6a7e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23a6a7e8746dff59db57405edad661a03e24730683a37d188c8e064c1b4e1914"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-31 03:19:05"
  condition:
    hash.sha256(0, filesize) == "23a6a7e8746dff59db57405edad661a03e24730683a37d188c8e064c1b4e1914"
}
```

### Sample 70: `8c661a70c9f29ed7`

| Field | Value |
|---|---|
| SHA-256 | `8c661a70c9f29ed7358f71db2683e18c9800e31bfee386ea4589f74b30090087` |
| Family label | `Mirai` |
| File name | `nabarm6` |
| File type | `elf` |
| First seen | `2026-12-31 03:18:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8249c21b3745142623c3bfcbb9b1464b` |
| SHA-1 | `2812c1aaaefd0823efce02e933949419d531d7db` |
| SHA-256 | `8c661a70c9f29ed7358f71db2683e18c9800e31bfee386ea4589f74b30090087` |
| SHA3-384 | `b90d376eaac598730a8f978d70d7e37ebb13265c2869196ced3920789de53508bbdb6254e9f435d331f943d8e295e055` |
| TLSH | `T178D31956BC519B11D6C622BAFF1E528E33131BBCE3EA72129D146B3063878A70F7B445` |
| TELFHASH | `t17e4121a1fb480edca7d18196818fa01b9bf931bd533938515b2da64f4d42ed1322e837` |
| SSDEEP | `3072:ok6ymS5FJpZlHIZgTe8XPmGWKG/NaMi27YIWw1:obKFHW8XPm5KGVa40w1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_8c661a70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c661a70c9f29ed7358f71db2683e18c9800e31bfee386ea4589f74b30090087"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-31 03:18:04"
  condition:
    hash.sha256(0, filesize) == "8c661a70c9f29ed7358f71db2683e18c9800e31bfee386ea4589f74b30090087"
}
```

### Sample 71: `a47861600ff70c12`

| Field | Value |
|---|---|
| SHA-256 | `a47861600ff70c126836dfcbb54cc63fcc219750a7e864a6230373f43d5d4801` |
| Family label | `Mirai` |
| File name | `nabmips` |
| File type | `elf` |
| First seen | `2026-12-31 03:13:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f064337d3d14ae66c5598030ebbe9ea` |
| SHA-1 | `3ff5cf154e5356f0007cf33851b366ddb8d72442` |
| SHA-256 | `a47861600ff70c126836dfcbb54cc63fcc219750a7e864a6230373f43d5d4801` |
| SHA3-384 | `d74e6fd7914fc94513b17286bc5a0d83a53323b6a92e48ca623784913cd6de2317fcc0e35d482b97d55c542ed254ba6a` |
| TLSH | `T106F3D85E7E219F6DF268C6344BB74F30A79923E627E1D585D1ACD5002E2038D682FF68` |
| TELFHASH | `t18b218e1c4a7423f097765cad1aedff72e5a030db4a226d378e10a9adaa7dd429d00c1c` |
| SSDEEP | `3072:uTjXUY5FCPWWMGm5BppZI1uu0Nz5LLqYeKx62ZekD:4/XGmJtHLLqYeIBeC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_a4786160
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a47861600ff70c126836dfcbb54cc63fcc219750a7e864a6230373f43d5d4801"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-31 03:13:07"
  condition:
    hash.sha256(0, filesize) == "a47861600ff70c126836dfcbb54cc63fcc219750a7e864a6230373f43d5d4801"
}
```

### Sample 72: `2c63828defd147b8`

| Field | Value |
|---|---|
| SHA-256 | `2c63828defd147b89ce743d4c8d8f2e72dff6ba17f4c7d27a9d70667e08aa771` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:13:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4b63fba7c2d99c143fd1c88bd81913a8` |
| SHA-1 | `553d96259b7cec55318fadd7509b796817a74f37` |
| SHA-256 | `2c63828defd147b89ce743d4c8d8f2e72dff6ba17f4c7d27a9d70667e08aa771` |
| SHA3-384 | `18496978bc133b6f8c38cb25c70b3743c4da76461194a7dd6d1451eab0dfbe5ba51cd7d4c0004528b44fb78261328584` |
| TLSH | `T132D58D4BF56244ACD9AAC834934FE173E614B8994127753B3FC05B112F7AE609F0DBA2` |
| SSDEEP | `49152:KYsYAS1+bdmg/idU1kK78Lg4Wb7XbTqgwIU6igpda:Ro00Xkc8Cb7igP+yo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_2c63828d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c63828defd147b89ce743d4c8d8f2e72dff6ba17f4c7d27a9d70667e08aa771"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:13:04"
  condition:
    hash.sha256(0, filesize) == "2c63828defd147b89ce743d4c8d8f2e72dff6ba17f4c7d27a9d70667e08aa771"
}
```

### Sample 73: `aaae0b3ef755c038`

| Field | Value |
|---|---|
| SHA-256 | `aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4` |
| Family label | `Mirai` |
| File name | `aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4` |
| File type | `elf` |
| First seen | `2026-12-31 03:12:30` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, mozi, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `26ef87415b58ecf471d3fb31685e37be` |
| SHA-1 | `8af9e6afc7d7e92eadaad3e3cabff3cf6a2af6c6` |
| SHA-256 | `aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4` |
| SHA3-384 | `df9da7342c91d9a9ea5b2f584052f5eaa426203ed4db556c2909befc9653d8aab420b8ec683a85456739fcb8e3fe59c1` |
| TLSH | `T15034398AFD81AF25D5D4227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOR:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_aaae0b3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4"
    family = "Mirai"
    file_name = "aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4"
    file_type = "elf"
    first_seen = "2026-12-31 03:12:30"
  condition:
    hash.sha256(0, filesize) == "aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4"
}
```

### Sample 74: `93975737819eb27a`

| Field | Value |
|---|---|
| SHA-256 | `93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c` |
| Family label | `Mirai` |
| File name | `93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c` |
| File type | `elf` |
| First seen | `2026-12-31 03:12:11` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff0da4780471651f9cf8d915007e500b` |
| SHA-1 | `ca2d62689839bc0e987533806f00e7771b1a7f3a` |
| SHA-256 | `93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c` |
| SHA3-384 | `2ff3893dcc5bf487aeb4f2250e89e84c73bc7fc4ee089ce051b66a7a030149ab306fc17963a0a98e7819a6c5f3c40d3a` |
| TLSH | `T11E543A8AFD81AE25D5C122BBFE2F428A331317B8D2EB71129D145F2476CA94F0F7A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_93975737
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c"
    family = "Mirai"
    file_name = "93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c"
    file_type = "elf"
    first_seen = "2026-12-31 03:12:11"
  condition:
    hash.sha256(0, filesize) == "93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c"
}
```

### Sample 75: `55d6462d7a91ff91`

| Field | Value |
|---|---|
| SHA-256 | `55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143` |
| Family label | `Mirai` |
| File name | `55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143` |
| File type | `elf` |
| First seen | `2026-12-31 03:10:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `276a7ba5422c7bc8477c6a55cc907a20` |
| SHA-1 | `34404e160b00b29cd5d28f4b12382ec47855836f` |
| SHA-256 | `55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143` |
| SHA3-384 | `ac9293da3660f293fd1f0e99265bc6faab26786712d04e5f5c05755c78941a64e2aab7cd3bc67ca5feb73dc67b404d59` |
| TLSH | `T122E3199FFD81AE6546C127BBFE2E418A331317B4D2EB71029D141F2876CA94F0E7A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabET:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_55d6462d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143"
    family = "Mirai"
    file_name = "55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:20"
  condition:
    hash.sha256(0, filesize) == "55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143"
}
```

### Sample 76: `3e0682c2a98eb411`

| Field | Value |
|---|---|
| SHA-256 | `3e0682c2a98eb411a65564014fbc68fdca8c33ea37805ff30787c4e1f66f558d` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-31 03:10:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2dbcaf16ca464bbad4481a8e840a7bdb` |
| SHA-1 | `832166f3ffb89a7e5884aac5282d4e48543f2bd9` |
| SHA-256 | `3e0682c2a98eb411a65564014fbc68fdca8c33ea37805ff30787c4e1f66f558d` |
| SHA3-384 | `e6800c60a21ee12b6a77efb79dfa968ba217844f7f5a8e9e1c91f289fe01f19e966a1dd934491baeddda251b39615ce6` |
| TLSH | `T166C37D467B1D0947F1565DF0393F3BE1D3EDD5A021F0A689251EFA8A81B2EB20286DCD` |
| SSDEEP | `3072:/OKVETR5OOuLWDFzCkwS0FpfkqscoxB9ONFP:WQWuLIZCK07scgB9MFP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_3e0682c2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e0682c2a98eb411a65564014fbc68fdca8c33ea37805ff30787c4e1f66f558d"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:16"
  condition:
    hash.sha256(0, filesize) == "3e0682c2a98eb411a65564014fbc68fdca8c33ea37805ff30787c4e1f66f558d"
}
```

### Sample 77: `10788b1494a1b05e`

| Field | Value |
|---|---|
| SHA-256 | `10788b1494a1b05ea2422debd852b4b04853dea2104d225cea81d8f5d099ee22` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:10:14` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94775d45ddea7f96ad9c8c70b38aa6c7` |
| SHA-1 | `f403f8f0fb5dbedcf656d565ae5dfa52f0fab304` |
| SHA-256 | `10788b1494a1b05ea2422debd852b4b04853dea2104d225cea81d8f5d099ee22` |
| SHA3-384 | `6d7631903e28550fc7417722c029bd023f234498487f8c0dac47032ef4747f4740b50eec60740c9919b0a089835f9c5d` |
| TLSH | `T172D58D4BF56244ACD9AAC834934FE173E614B8994127753B3FC05B112F7AE609F0DBA2` |
| SSDEEP | `49152:KYsYAS1+bdmg/idU1kK78Lg4Wb7XbTqgwIU6igpdl:Ro00Xkc8Cb7igP+yr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_10788b14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10788b1494a1b05ea2422debd852b4b04853dea2104d225cea81d8f5d099ee22"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:14"
  condition:
    hash.sha256(0, filesize) == "10788b1494a1b05ea2422debd852b4b04853dea2104d225cea81d8f5d099ee22"
}
```

### Sample 78: `4d5d708b054a83cc`

| Field | Value |
|---|---|
| SHA-256 | `4d5d708b054a83cc7b3cf21c7044adfbcf6afd1e024c5eb19b2fe6045e02a3da` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-31 03:10:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6de4054cdc0bf435feb748f81416de79` |
| SHA-1 | `c935d7b740332b4ce10ae2c9387ed12c1fa81376` |
| SHA-256 | `4d5d708b054a83cc7b3cf21c7044adfbcf6afd1e024c5eb19b2fe6045e02a3da` |
| SHA3-384 | `133ae29a888e5c14565e8f0cd2e8b6b495069f84e3b6f66e4e99495ec84aac3c62db401ed11170ccb967052bff20eba0` |
| TLSH | `T114D31846BC80AF11D5D535BAFF1E528A33231BBCE3EA71129D146B20638B95B0F7B541` |
| TELFHASH | `t11e3135b2fe181fcd53c58215d1ee512b2fa931ba6b3634029a2e5f4f4b82cc27015036` |
| SSDEEP | `3072:ONJamcsYtPsHjZjzJUv0mToN8aPdzuxhxp6/94xrw4:ON7FXhJu70GaPdzuxhi/Gw4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_4d5d708b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d5d708b054a83cc7b3cf21c7044adfbcf6afd1e024c5eb19b2fe6045e02a3da"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:11"
  condition:
    hash.sha256(0, filesize) == "4d5d708b054a83cc7b3cf21c7044adfbcf6afd1e024c5eb19b2fe6045e02a3da"
}
```

### Sample 79: `7508d18558426f72`

| Field | Value |
|---|---|
| SHA-256 | `7508d18558426f724c87ab0827470ee6f748e0e4a5866c1b0ce7adbf509c4865` |
| Family label | `unknown` |
| File name | `bot.aarch64` |
| File type | `elf` |
| First seen | `2026-12-31 03:10:08` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a82d14a475c0ffec335c9196505359ab` |
| SHA-1 | `5f47d44b71714f07c1f33e79013bde08072dc5d1` |
| SHA-256 | `7508d18558426f724c87ab0827470ee6f748e0e4a5866c1b0ce7adbf509c4865` |
| SHA3-384 | `c247d77cd881a0795217179adf48ad3adabbc41d78bd65468d22da575938fc780fe18fb892f8f6fb55df66ba15bd9e84` |
| TLSH | `T135566B56FC2D7862D6C9B5702F6202953239FC485F82D7236618FB3DA9F27948F23261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:GqI4Khk/AJgrnOJe+6+/3WcClaDkR0gU4zRpsBrbjhpb5EA:GqIFG/rnAeA/3WcpYRsPFEA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_7508d185
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7508d18558426f724c87ab0827470ee6f748e0e4a5866c1b0ce7adbf509c4865"
    family = "unknown"
    file_name = "bot.aarch64"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:08"
  condition:
    hash.sha256(0, filesize) == "7508d18558426f724c87ab0827470ee6f748e0e4a5866c1b0ce7adbf509c4865"
}
```

### Sample 80: `3389efd3182b4ee4`

| Field | Value |
|---|---|
| SHA-256 | `3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61` |
| Family label | `Mirai` |
| File name | `3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61` |
| File type | `elf` |
| First seen | `2026-12-31 03:09:35` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46234db90955fda489401872356dcc67` |
| SHA-1 | `69fa440da32bfae5f0277ebbe1e5f5d71c87bc46` |
| SHA-256 | `3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61` |
| SHA3-384 | `4295227e584774dcc8894623507399678402d63b34bca5dd715656906b6aef6508f913e94d0c130d4abe8c04c130a649` |
| TLSH | `T16602D886EE92D191CDCC137BAD2D858D3311F3A6C1EA3182DE4D5B2CB2CA58D1E65683` |
| SSDEEP | `192:ClcTnOaDjV79bAT9SK0WIyDZA0LB9XYkTl89Vlscw82:CMnLhb4FlDZAsB2Jh+82` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_080_3389efd3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61"
    family = "Mirai"
    file_name = "3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61"
    file_type = "elf"
    first_seen = "2026-12-31 03:09:35"
  condition:
    hash.sha256(0, filesize) == "3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61"
}
```

### Sample 81: `1624db66b690479d`

| Field | Value |
|---|---|
| SHA-256 | `1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df` |
| Family label | `Mirai` |
| File name | `1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df` |
| File type | `elf` |
| First seen | `2026-12-31 03:09:12` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33a4b6e28d808634be3d7b92e7527c56` |
| SHA-1 | `fd6b62e433028535653f6bee10edc7b0cf2f4c29` |
| SHA-256 | `1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df` |
| SHA3-384 | `7428c6b56b40790ff13b577a1b085fcb1ebab5d139550b7211c39df1642ee21a67c199109ed3fab6db55a94ae955eef7` |
| TLSH | `T17363F786BC818A9699C423BBB97D81CD331337B8D2DF7103DD151F18B6CA94F0E6A952` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3Lz:T2s/ITo7WCkybotgsJ913DhrbW4Uv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_1624db66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df"
    family = "Mirai"
    file_name = "1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df"
    file_type = "elf"
    first_seen = "2026-12-31 03:09:12"
  condition:
    hash.sha256(0, filesize) == "1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df"
}
```

### Sample 82: `983d9bbe7eee48f4`

| Field | Value |
|---|---|
| SHA-256 | `983d9bbe7eee48f46cefb473787630c5be3db8edeb8b5d39326ee9c883fcc10e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 03:02:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6aea12c6718dbf78c55b716b6b41fc96` |
| SHA-1 | `135dbc05cdbeb2ccb7c9cfabed936acaa750952e` |
| SHA-256 | `983d9bbe7eee48f46cefb473787630c5be3db8edeb8b5d39326ee9c883fcc10e` |
| SHA3-384 | `9bb4534053cf46133fa33482a49cef2d7c3d78966e668d656cf21d12fcd1a6d01b1b03715e6fc5ae3b34053fc32a18c3` |
| TLSH | `T13C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS6:SDjxB4m5n8XlaPWi+d+a4TjxQP4U` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_082_983d9bbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "983d9bbe7eee48f46cefb473787630c5be3db8edeb8b5d39326ee9c883fcc10e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:02:04"
  condition:
    hash.sha256(0, filesize) == "983d9bbe7eee48f46cefb473787630c5be3db8edeb8b5d39326ee9c883fcc10e"
}
```

### Sample 83: `2646214feef7d600`

| Field | Value |
|---|---|
| SHA-256 | `2646214feef7d600ffbbd7436a1ba58c5317b66e3a3be63e0b7f8c86a73a2a68` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-31 02:59:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4e67ebc3a9ab42fbebf49a1063e985c` |
| SHA-1 | `4e79e6ba8dcd83d92aead9051b41a937f2ac90f5` |
| SHA-256 | `2646214feef7d600ffbbd7436a1ba58c5317b66e3a3be63e0b7f8c86a73a2a68` |
| SHA3-384 | `aeb55a0fdc5c98039d3c02f5ecc362777720fcaa1e1b75e8f1d7db1c487911f8c185bfc2630c9257018c34934f3514f3` |
| TLSH | `T1EE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSU:SDjxB4m5n8XlaPWi+d+a4TjxQP4K` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_083_2646214f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2646214feef7d600ffbbd7436a1ba58c5317b66e3a3be63e0b7f8c86a73a2a68"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 02:59:04"
  condition:
    hash.sha256(0, filesize) == "2646214feef7d600ffbbd7436a1ba58c5317b66e3a3be63e0b7f8c86a73a2a68"
}
```

### Sample 84: `ff8cdbdd9bde7f99`

| Field | Value |
|---|---|
| SHA-256 | `ff8cdbdd9bde7f995e5f40e74ab988d97c8a81906278aa386d2c1e1b4e3f099c` |
| Family label | `unknown` |
| File name | `agent` |
| File type | `sh` |
| First seen | `2026-12-31 02:56:09` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `75f61268b43429f9c8ad2985ecc87279` |
| SHA-1 | `e1a3e33384ba66af06fe10bc27fa9fcb537ac9e6` |
| SHA-256 | `ff8cdbdd9bde7f995e5f40e74ab988d97c8a81906278aa386d2c1e1b4e3f099c` |
| SHA3-384 | `fb2dbc300295f27ca684ccb03a288f10825d7cd1296eaf513d83dac4686b24fa477d0c8968a2180fa0bc205d4122d3cd` |
| TLSH | `T133C1D676FD99A6B4B50D04B8B98C188EFEC38A2D0BF87D169927D845707C00F725E2B1` |
| SSDEEP | `96:Frn5AWD1EkiWD1C4sFst6/PqvE/elhPu2LXMuJ9UgPFrpFTTLasJS7faiTqFxIOb:x5AWD1EWD1C4sFsgj6PjLXMuRFfuOS7O` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_ff8cdbdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff8cdbdd9bde7f995e5f40e74ab988d97c8a81906278aa386d2c1e1b4e3f099c"
    family = "unknown"
    file_name = "agent"
    file_type = "sh"
    first_seen = "2026-12-31 02:56:09"
  condition:
    hash.sha256(0, filesize) == "ff8cdbdd9bde7f995e5f40e74ab988d97c8a81906278aa386d2c1e1b4e3f099c"
}
```

### Sample 85: `33399f5e51f74b03`

| Field | Value |
|---|---|
| SHA-256 | `33399f5e51f74b0384719376849ee481511f63214bed3c5301c4f8d98d113dd5` |
| Family label | `unknown` |
| File name | `l10` |
| File type | `elf` |
| First seen | `2026-12-31 02:56:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `66688a4aba5fa58c229c1ef819bef14f` |
| SHA-1 | `3254f7ec27bf2959335bc8a2a655975e708b1c09` |
| SHA-256 | `33399f5e51f74b0384719376849ee481511f63214bed3c5301c4f8d98d113dd5` |
| SHA3-384 | `c949a399ef1ce5eab04e890832332e52a41ee4e6af5f96ccce4ed4c1fe4bb73569e61a91d547c2fca3cd72db94706b91` |
| TLSH | `T1ACD374692FC32FA9D5DC13BD55EE335A52903F5851E5022623F4CBE43506B3CAB9A88C` |
| SSDEEP | `1536:e1GWBpOF6DCqIWiJbSv/L1OW0/RsB40EnYoZMdEihEkFNcyUFtqxfxpWEiCE33cV:0Np4pwJOW+R3HuhitqZOf3xgnr0do21A` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_33399f5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33399f5e51f74b0384719376849ee481511f63214bed3c5301c4f8d98d113dd5"
    family = "unknown"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-31 02:56:04"
  condition:
    hash.sha256(0, filesize) == "33399f5e51f74b0384719376849ee481511f63214bed3c5301c4f8d98d113dd5"
}
```

### Sample 86: `04d08a2d5dc1eb17`

| Field | Value |
|---|---|
| SHA-256 | `04d08a2d5dc1eb17303599bcc353374192c9c74777225944ea881ca005d354fd` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-31 02:52:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58ff01b597cc606a9ae514c2df5c98a4` |
| SHA-1 | `08e52f4db396fde5165db75f4956b10c0347f500` |
| SHA-256 | `04d08a2d5dc1eb17303599bcc353374192c9c74777225944ea881ca005d354fd` |
| SHA3-384 | `305a67a2ec4197ca1478ab94108bad5fefb38334bd981303fce1d623d64fdd1bcb0baec1e31aaea2f7d18935ef621f97` |
| TLSH | `T114A36BC5D797E4B7E81504F4102FF7379732E23B5128EE8BD768A936AC22542861E78C` |
| TELFHASH | `t1e74126bdfe7208e43bc0a903728e6731cd3d775b15643aa309f2652436d6462927bd38` |
| SSDEEP | `1536:yo+ylrN1FlsInoGL7xqFw/XzaIG68ojXjEQOIQs5pafH7GWMVfpRMd1mHlV9a8Pg:/1xRyojXwQOIrYHHMtMSHT9a0A` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_04d08a2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04d08a2d5dc1eb17303599bcc353374192c9c74777225944ea881ca005d354fd"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-31 02:52:05"
  condition:
    hash.sha256(0, filesize) == "04d08a2d5dc1eb17303599bcc353374192c9c74777225944ea881ca005d354fd"
}
```

### Sample 87: `551d78f3d7b5d0a3`

| Field | Value |
|---|---|
| SHA-256 | `551d78f3d7b5d0a39c367b3a8ca0092a463f740e56c86948c11d0833b0d36bf7` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-31 02:51:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c15355ad6f4727c7250f03e7b0939a87` |
| SHA-1 | `7de42ec37bec4bca67fdd04bd7dac029777756fa` |
| SHA-256 | `551d78f3d7b5d0a39c367b3a8ca0092a463f740e56c86948c11d0833b0d36bf7` |
| SHA3-384 | `9e85572cbad588de091060bbf9bee03948696725ab42652c996553646dcef4d7a48ad5857e4dde8a06b145a476f49571` |
| TLSH | `T14FB36BD3B800DEBDF809DB7744634606B274E36145C31F36A257BE63A97A2E40D62F86` |
| SSDEEP | `1536:l90MAS1DOowL7LX+Y87l/gJUNknxHW88FNM1moOXvu8HCr/PstkWS+qG1deCFwxX:l90fL7bCu6NknxHWSSvZH8s8CmX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_551d78f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551d78f3d7b5d0a39c367b3a8ca0092a463f740e56c86948c11d0833b0d36bf7"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-31 02:51:06"
  condition:
    hash.sha256(0, filesize) == "551d78f3d7b5d0a39c367b3a8ca0092a463f740e56c86948c11d0833b0d36bf7"
}
```

### Sample 88: `278c6f2da68b832c`

| Field | Value |
|---|---|
| SHA-256 | `278c6f2da68b832c8d015683ff68fb3756e2dbfba947a40ae138268efebe6852` |
| Family label | `Mirai` |
| File name | `zersh4` |
| File type | `elf` |
| First seen | `2026-12-31 02:51:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5272b909055649a4ac27c0cc4c363ad` |
| SHA-1 | `193d83029b4ead10ce2ab92183eb4e7e240ff778` |
| SHA-256 | `278c6f2da68b832c8d015683ff68fb3756e2dbfba947a40ae138268efebe6852` |
| SHA3-384 | `f252596d31a8bc4db59a4e775d0ea6147a3ebf19ab9fdfd662d4ae196dae034229ca3a7695d77e872c943839ced2cd74` |
| TLSH | `T133B3AEA2D4FD6E64D2181AF1B474AE7D8727E49442131EF9E4A0C7A854C3ED8B00E7B8` |
| SSDEEP | `3072:+HcK2Ebkc862TcwPz/ZU1KayuMABPZ/ig4wHKfx//w/:w2dLjw6h/w/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_278c6f2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "278c6f2da68b832c8d015683ff68fb3756e2dbfba947a40ae138268efebe6852"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-31 02:51:03"
  condition:
    hash.sha256(0, filesize) == "278c6f2da68b832c8d015683ff68fb3756e2dbfba947a40ae138268efebe6852"
}
```

### Sample 89: `9754451828f38816`

| Field | Value |
|---|---|
| SHA-256 | `9754451828f38816636b1d6401c299cb4a6be4b05b5d418ea88684d53c8654da` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-31 02:49:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d6cfdc78c1f271fe9b2624b8db00791` |
| SHA-1 | `252999b0e42a4cbf7708f37c185136bf0f9c96e4` |
| SHA-256 | `9754451828f38816636b1d6401c299cb4a6be4b05b5d418ea88684d53c8654da` |
| SHA3-384 | `4fefe34612e0c3d725ac2424528c0c282508e654ccf89bc56ee94ee73d1a5e02a042c5cafdb638039110b603bb1b01b6` |
| TLSH | `T14EC32A85FC619A22CBD636B7FF6E838D771717A8D3E932028D156F20239B8560B3B511` |
| TELFHASH | `t1c941333afb1c179c7be1828cd6cdd02a1fb871e86b252460dd6d5f4f4682ac1712d41a` |
| SSDEEP | `3072:OS+/IrDTyBjUMga3HRVc2YkgiX+UeXKYiHPJ9DQAyY:OSMIrKxUMgUHY/iOXBiHPTtyY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_97544518
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9754451828f38816636b1d6401c299cb4a6be4b05b5d418ea88684d53c8654da"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:11"
  condition:
    hash.sha256(0, filesize) == "9754451828f38816636b1d6401c299cb4a6be4b05b5d418ea88684d53c8654da"
}
```

### Sample 90: `fe4c8f4c276d3e74`

| Field | Value |
|---|---|
| SHA-256 | `fe4c8f4c276d3e743d1383dc20d5a1b99d1796db92beb51f69a1d223eda38dc6` |
| Family label | `unknown` |
| File name | `8` |
| File type | `elf` |
| First seen | `2026-12-31 02:49:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e91e0e336542cce560d13fdce4459bb5` |
| SHA-1 | `d69282cd5cc6d563e22d2f06ceeb15e614b48d56` |
| SHA-256 | `fe4c8f4c276d3e743d1383dc20d5a1b99d1796db92beb51f69a1d223eda38dc6` |
| SHA3-384 | `9b054db3823422e375fbd4237f3360910ef5889b11c20ae2755f3a41f515235123d0009e5c6f2889b7e341134d1de8d7` |
| TLSH | `T1EA9552286DC83BF6C46C9F78A4EECD6722A02A1441F5857951A5DEC5BC4A2387F87CCC` |
| SSDEEP | `24576:zoYScIgOEFpiXDeD3S7oGxo3jVM6OJaeav7iCp61RO+tIW:zyUQ6OJ2TqNl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_fe4c8f4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe4c8f4c276d3e743d1383dc20d5a1b99d1796db92beb51f69a1d223eda38dc6"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:09"
  condition:
    hash.sha256(0, filesize) == "fe4c8f4c276d3e743d1383dc20d5a1b99d1796db92beb51f69a1d223eda38dc6"
}
```

### Sample 91: `6c955eda279b5c77`

| Field | Value |
|---|---|
| SHA-256 | `6c955eda279b5c77d9be3935473ce5ea7a410f97af1f0e6746ab6049d74f68ff` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-31 02:49:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed9539f5417d49e1309aefb329bd0f89` |
| SHA-1 | `fa79629b763fa67a1dec86f92bb1eb99311e3299` |
| SHA-256 | `6c955eda279b5c77d9be3935473ce5ea7a410f97af1f0e6746ab6049d74f68ff` |
| SHA3-384 | `efa49febc6c9cae4f61a7cf4ce1e46054d11b814c550f1e62e6dd5dc74283fc82b556506bf81a602f4e900e4c722c8e9` |
| TLSH | `T157E31856BD819F11D6D536BAFE1E528A33131BBCE3EA71029D246B2023CB85B0F7B541` |
| TELFHASH | `t14a416365cfa80dddb3dc8008a2a9313b4ae832fd6b1135029f34af5f1d838d1b029827` |
| SSDEEP | `3072:P5sdNmS5klZNHaZ9AZ44Tnf27lTWMVkaqHk+A7FAJE/jC3wdu:PDKsBZ44Tn8dVSaqHVA7FAECwdu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_6c955eda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c955eda279b5c77d9be3935473ce5ea7a410f97af1f0e6746ab6049d74f68ff"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:06"
  condition:
    hash.sha256(0, filesize) == "6c955eda279b5c77d9be3935473ce5ea7a410f97af1f0e6746ab6049d74f68ff"
}
```

### Sample 92: `9b561ea862a0fa73`

| Field | Value |
|---|---|
| SHA-256 | `9b561ea862a0fa73cff400e6b28eede6a7e98c211fcd0a5d87a7e9984dc79fcb` |
| Family label | `Mirai` |
| File name | `nklm68k` |
| File type | `elf` |
| First seen | `2026-12-31 02:49:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4b78aa959dc8b2282ba7239d64ec057` |
| SHA-1 | `8809f8d937f427d35530fc1878fa783f9da58963` |
| SHA-256 | `9b561ea862a0fa73cff400e6b28eede6a7e98c211fcd0a5d87a7e9984dc79fcb` |
| SHA3-384 | `f30fd03ed5b94a5f6cd7eaef9da3987d4fd622d208ebbc0fddf7a71e6ce5a43de90fd439e513bc6bc47335bc9cd9a0fd` |
| TLSH | `T196B36CE7F800DEBDF809E77B445346067230E3A105835F36A257BA63A97A2D40977F86` |
| SSDEEP | `1536:T3fpwRQOZyv2v4hhKviSkUTfpdBB3IvguQ9cehvuo8FeM2tKPXjAffCrCHgFYq6m:rXETffXd/9cehvue6jYf8TMCSa` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_9b561ea8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b561ea862a0fa73cff400e6b28eede6a7e98c211fcd0a5d87a7e9984dc79fcb"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:04"
  condition:
    hash.sha256(0, filesize) == "9b561ea862a0fa73cff400e6b28eede6a7e98c211fcd0a5d87a7e9984dc79fcb"
}
```

### Sample 93: `1f37cc1a9ff2d433`

| Field | Value |
|---|---|
| SHA-256 | `1f37cc1a9ff2d433790915356e8f4db085f3831cc3d7830435c0bd767e1b6303` |
| Family label | `Redosdru` |
| File name | `1f5846ddba46cbef85bc8dba847c7017` |
| File type | `exe` |
| First seen | `2026-12-31 02:49:01` |
| Reporter | `malwareontap` |
| Tags | `dionaea, exe, honeypot, pe, Redosdru, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f5846ddba46cbef85bc8dba847c7017` |
| SHA-1 | `d4e05d209c20d317268dc70a5b06bf7c64f7d336` |
| SHA-256 | `1f37cc1a9ff2d433790915356e8f4db085f3831cc3d7830435c0bd767e1b6303` |
| SHA3-384 | `eebd5b74b580e5c9edcc14c590b885fce1e8631b60b01efe6a8a2c8b7d2436f206700e4cd4bb2f71b4189ad6ab476226` |
| IMPHASH | `aa5ba6294e764a9fd4ab85a44768e287` |
| TLSH | `T182F39D03BAD6C8B3C16505308EA79FA96376FC748F111913A3847B1E6D376825E3B267` |
| SSDEEP | `3072:2T72UWH/5+mnpZ2SUG5oyecuFgIEKZMjw7k4LeQlJnr:2Tsh+i3uJEKZ6ck4ZP` |
| ICON-DHASH | `70cc86b2928eacb0` |

#### Technical Assessment

- The sample is tracked as `Redosdru` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Redosdru_093_1f37cc1a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f37cc1a9ff2d433790915356e8f4db085f3831cc3d7830435c0bd767e1b6303"
    family = "Redosdru"
    file_name = "1f5846ddba46cbef85bc8dba847c7017"
    file_type = "exe"
    first_seen = "2026-12-31 02:49:01"
  condition:
    hash.sha256(0, filesize) == "1f37cc1a9ff2d433790915356e8f4db085f3831cc3d7830435c0bd767e1b6303"
}
```

### Sample 94: `a22f8362aa87703b`

| Field | Value |
|---|---|
| SHA-256 | `a22f8362aa87703bfc69432013c39d6a35377da601fb9e9224f8fba9780bdaa8` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-31 02:47:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71a31eb1e01a96fe6cceb8d5b27e3f34` |
| SHA-1 | `57488bd42ccf03b475e841135d8cbf342478960a` |
| SHA-256 | `a22f8362aa87703bfc69432013c39d6a35377da601fb9e9224f8fba9780bdaa8` |
| SHA3-384 | `bac120232423f4eda5348cb91edc9762361b8658c651cf7c9a8defa9e834245a25fb05a0c1b7850d0608c185b0c80956` |
| TLSH | `T132C37D467B1D0947F1565DF0393F3BE1D3EDD5A021F0A689251EFA8A81B2EB20286DCD` |
| SSDEEP | `3072:/OKVETR5OOIiWDFzCkwS0FpfkqscoxB9ONFP:WQWIiIZCK07scgB9MFP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_a22f8362
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a22f8362aa87703bfc69432013c39d6a35377da601fb9e9224f8fba9780bdaa8"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-31 02:47:05"
  condition:
    hash.sha256(0, filesize) == "a22f8362aa87703bfc69432013c39d6a35377da601fb9e9224f8fba9780bdaa8"
}
```

### Sample 95: `8e7fe14897e49fb8`

| Field | Value |
|---|---|
| SHA-256 | `8e7fe14897e49fb87d812835c77ded76fbb5c2824c37a0957984a196bc6bd7d0` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-31 02:46:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d940853e16744ae4266b896cd9e4c4a6` |
| SHA-1 | `ff7bf79c338fe957b0bdc1bc1d59abf15ebca818` |
| SHA-256 | `8e7fe14897e49fb87d812835c77ded76fbb5c2824c37a0957984a196bc6bd7d0` |
| SHA3-384 | `6c0c24794b442712ee550273e3e2b05dbb7cd960ee0c7d98467322d7f85e801427dfa5ff83a51840e6a2cbf291da001d` |
| TLSH | `T1B7D31956BC519F11D6C262BAFE1E528E33131BBCE3EA72129D246B3063878670F7B445` |
| TELFHASH | `t1c9410661fb990bdce7c4405190cfa12b9be531bd172938515a2da74f4907ed2713e437` |
| SSDEEP | `3072:MRKmy19lZNHwZdl8YKoHj6hram/5a5Am7YJGwr:MTuvJNoHj6VamBaZpwr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_8e7fe148
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e7fe14897e49fb87d812835c77ded76fbb5c2824c37a0957984a196bc6bd7d0"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-31 02:46:06"
  condition:
    hash.sha256(0, filesize) == "8e7fe14897e49fb87d812835c77ded76fbb5c2824c37a0957984a196bc6bd7d0"
}
```

### Sample 96: `f8ed9c8e191b30a7`

| Field | Value |
|---|---|
| SHA-256 | `f8ed9c8e191b30a76ab75ea209a9801ef9aa0fe3e28eba89f5cdcda935659111` |
| Family label | `Mirai` |
| File name | `jklarm` |
| File type | `elf` |
| First seen | `2026-12-31 02:46:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c83b38f3bd2ce98bf646b65cd586f01e` |
| SHA-1 | `32adcad4c76d5a5ae1152e6ded2ba3210014f093` |
| SHA-256 | `f8ed9c8e191b30a76ab75ea209a9801ef9aa0fe3e28eba89f5cdcda935659111` |
| SHA3-384 | `8eb7d8ad8c7678cc72f090b822fbef2ae0f6d5efb40b867cf1f23f8a56c80e4cc3568ffa26527f6d5395adee330046d2` |
| TLSH | `T109C31A81FC619A22CBD62AB7FF6D838D371717A8D3EA71028D156F60238B8560F3B511` |
| TELFHASH | `t18bc08c3ab3481ab473012646ead191a4138b65ee4b21206a06888f0b8dc3911b20f505` |
| SSDEEP | `3072:BvXm7WrNOpjUMg+DYA0eGmRi3O+/9LIYePDB/v4WQ:Bv0WrkpUMgCugitJvePD9gWQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_f8ed9c8e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8ed9c8e191b30a76ab75ea209a9801ef9aa0fe3e28eba89f5cdcda935659111"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-31 02:46:04"
  condition:
    hash.sha256(0, filesize) == "f8ed9c8e191b30a76ab75ea209a9801ef9aa0fe3e28eba89f5cdcda935659111"
}
```

### Sample 97: `c7c5e9b23f7b1f89`

| Field | Value |
|---|---|
| SHA-256 | `c7c5e9b23f7b1f8932006c48adce0667338574bba46e754c171828dab2c83115` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-31 02:43:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cdf54f879532c2cee35333b2c76d9a80` |
| SHA-1 | `1dcd29ae3a26f7cf22ef15fbd779d3e8d93ee870` |
| SHA-256 | `c7c5e9b23f7b1f8932006c48adce0667338574bba46e754c171828dab2c83115` |
| SHA3-384 | `53cfa868611a279e2af97f9147579ab810ed47559d50fe188884a91d33d224001311a0561ac9c98de7c28aa4b8742964` |
| TLSH | `T1E4C35BD7F800DE7DF80AD77B816309067631A3A206831E756267B967F97A1D40B36F82` |
| SSDEEP | `1536:uRWZuSD5u4Zjn/vofjgNAggCCHZn3ED8/OnFK7s37MjL93XrvlGntW7f01deCFww:gWtBvofjg09HZn3EtV3gjLxCgCQM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_c7c5e9b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7c5e9b23f7b1f8932006c48adce0667338574bba46e754c171828dab2c83115"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-31 02:43:04"
  condition:
    hash.sha256(0, filesize) == "c7c5e9b23f7b1f8932006c48adce0667338574bba46e754c171828dab2c83115"
}
```

### Sample 98: `9f9f6bd249ab3e9d`

| Field | Value |
|---|---|
| SHA-256 | `9f9f6bd249ab3e9de822d7bb7e50a8239e7877b6030c8707de8438e9191d05c0` |
| Family label | `unknown` |
| File name | `macho_9f9f6bd249ab.bin` |
| File type | `macho` |
| First seen | `2026-12-31 02:42:28` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e046bf61e04bbbb90d2dd6cbbf40c4b` |
| SHA-1 | `c4ff21cdeca608513b7620a383939482a449c125` |
| SHA-256 | `9f9f6bd249ab3e9de822d7bb7e50a8239e7877b6030c8707de8438e9191d05c0` |
| SHA3-384 | `433480dec92f960abb5da95209d7325c57473873d97022560578326ffad16784b758dc2b02b8d513a9d5c5665123d2b5` |
| TLSH | `T1F8061240CFAA01ABC9584133ACC94F168B743091CD84DEE9175A6A99CE3779377E70BE` |
| SSDEEP | `49152:tSp01K8pEqjfz+2xar6W4ZQT74GV2sznuAZ4wlfjeiZarqsedI:tSeKg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_9f9f6bd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f9f6bd249ab3e9de822d7bb7e50a8239e7877b6030c8707de8438e9191d05c0"
    family = "unknown"
    file_name = "macho_9f9f6bd249ab.bin"
    file_type = "macho"
    first_seen = "2026-12-31 02:42:28"
  condition:
    hash.sha256(0, filesize) == "9f9f6bd249ab3e9de822d7bb7e50a8239e7877b6030c8707de8438e9191d05c0"
}
```

### Sample 99: `b8ebb575978e464e`

| Field | Value |
|---|---|
| SHA-256 | `b8ebb575978e464e612c7587fb8022879320560f5a6be9822bbceb5030e5e9ad` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-31 02:40:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0733665ac68bbbefd7a93843740cdeb7` |
| SHA-1 | `afcfc9d3b9ed2a9177aefebce445c1f37b8cb4b7` |
| SHA-256 | `b8ebb575978e464e612c7587fb8022879320560f5a6be9822bbceb5030e5e9ad` |
| SHA3-384 | `f5823ab8077089976e3643ed25f2bdc361554adf17cddfe675260651a06934a4760a4095d48ba3045da132039bee6f64` |
| TLSH | `T1C7D35C637D760D1BC8C4AC7611F3C261F1F657DA11AC8A1A7DA10E8CEF6468032676BE` |
| SSDEEP | `3072:jJPvWwU9Ss/R5vHAdpAiKQaCBjoU5cjY+BbOfyZELUMNwsb9Z:pWwUEs/R5vHAdpAiK1CBjoU5cjzEaoya` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_b8ebb575
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8ebb575978e464e612c7587fb8022879320560f5a6be9822bbceb5030e5e9ad"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-31 02:40:09"
  condition:
    hash.sha256(0, filesize) == "b8ebb575978e464e612c7587fb8022879320560f5a6be9822bbceb5030e5e9ad"
}
```

### Sample 100: `51cedc313128e5ef`

| Field | Value |
|---|---|
| SHA-256 | `51cedc313128e5ef8c4705f9d3476cd94f27a9f872d429d169252f646823aa27` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-31 02:40:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a74a3ea8ea9b8b2e3adaa20d41c1e790` |
| SHA-1 | `1306e0e91e8ee06e291f83a201c87e7cae74d5ef` |
| SHA-256 | `51cedc313128e5ef8c4705f9d3476cd94f27a9f872d429d169252f646823aa27` |
| SHA3-384 | `f79c16405204428f112a8fb2a769f56b208e8df06fc6802bd050c500eff75f2dda57503f7967417fadc23e09d11b2475` |
| TLSH | `T1B4C32B81FC61AA22CBD62AB7FF6E834D771757A8D2E53202DD196F3023978560B3B501` |
| TELFHASH | `t14d311e3adf68198cafe585d8858d502a0fec70e92b253541fe3c569f5682d81313d02d` |
| SSDEEP | `3072:eZIB3Jr/ibjUMgFVRIHs0s7mwY+jK871AeG:eZo3JraPUMgqM1kiKYueG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_100_51cedc31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51cedc313128e5ef8c4705f9d3476cd94f27a9f872d429d169252f646823aa27"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-31 02:40:06"
  condition:
    hash.sha256(0, filesize) == "51cedc313128e5ef8c4705f9d3476cd94f27a9f872d429d169252f646823aa27"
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
 * Generated: 2026-12-31T06:48:21.232341+00:00
 */

rule MalwareBazaar_unknown_001_b519700e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8"
    family = "unknown"
    file_name = "b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8"
    file_type = "elf"
    first_seen = "2026-12-31 06:47:58"
  condition:
    hash.sha256(0, filesize) == "b519700ee4ed2e5ec08586bf05a6ef6fea3823ee48fa3ff5a44e67f30e9c2ce8"
}

rule MalwareBazaar_unknown_002_b3526ca0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32"
    family = "unknown"
    file_name = "b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32"
    file_type = "elf"
    first_seen = "2026-12-31 06:47:36"
  condition:
    hash.sha256(0, filesize) == "b3526ca0f152ca5a202ba2f617a351042d19905047576c59e2eee193d3ff5b32"
}

rule MalwareBazaar_unknown_003_39d668ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51"
    family = "unknown"
    file_name = "39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51"
    file_type = "elf"
    first_seen = "2026-12-31 06:45:47"
  condition:
    hash.sha256(0, filesize) == "39d668edd6d931da2c385ac0eea5c55f9d44873341bb594e00f2f06a0c6aaa51"
}

rule MalwareBazaar_unknown_004_9b69202a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b69202a11a5268eab904e057952e6e14076906db648386d73b9276334644070"
    family = "unknown"
    file_name = "PDFコンポーネント更新_JA.exe"
    file_type = "exe"
    first_seen = "2026-12-31 06:33:21"
  condition:
    hash.sha256(0, filesize) == "9b69202a11a5268eab904e057952e6e14076906db648386d73b9276334644070"
}

rule MalwareBazaar_unknown_005_5684e429
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5684e42985edd8f567a583ffb2f5eb5f55948b6231df469444b545ad71888d9e"
    family = "unknown"
    file_name = "5684e42985edd8f5.bin"
    file_type = "elf"
    first_seen = "2026-12-31 06:25:35"
  condition:
    hash.sha256(0, filesize) == "5684e42985edd8f567a583ffb2f5eb5f55948b6231df469444b545ad71888d9e"
}

rule MalwareBazaar_unknown_006_12d68761
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12d6876103ab84d426cdb89368e7440151c44067d78b39b38e422f8d5d447d41"
    family = "unknown"
    file_name = "12d6876103ab84d4.bin"
    file_type = "elf"
    first_seen = "2026-12-31 06:25:27"
  condition:
    hash.sha256(0, filesize) == "12d6876103ab84d426cdb89368e7440151c44067d78b39b38e422f8d5d447d41"
}

rule MalwareBazaar_unknown_007_d1e13533
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1e1353310fbdce57ba09a20adcad11444988503b1bd0267f382ea4520866a35"
    family = "unknown"
    file_name = "d1e1353310fbdce5.bin"
    file_type = "elf"
    first_seen = "2026-12-31 06:25:18"
  condition:
    hash.sha256(0, filesize) == "d1e1353310fbdce57ba09a20adcad11444988503b1bd0267f382ea4520866a35"
}

rule MalwareBazaar_unknown_008_9e4e82b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e4e82b19e00caedf8d9f9f71c7415d21b469913c0b209bf45a74ff7f4117ece"
    family = "unknown"
    file_name = "pool-agent-linux-mips"
    file_type = "elf"
    first_seen = "2026-12-31 06:17:04"
  condition:
    hash.sha256(0, filesize) == "9e4e82b19e00caedf8d9f9f71c7415d21b469913c0b209bf45a74ff7f4117ece"
}

rule MalwareBazaar_Mirai_009_8b91bd72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62"
    family = "Mirai"
    file_name = "8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62"
    file_type = "elf"
    first_seen = "2026-12-31 06:16:41"
  condition:
    hash.sha256(0, filesize) == "8b91bd723b77e7f2808c73c153f010992294e232c675b0f7d95c0d4a12a8eb62"
}

rule MalwareBazaar_Mirai_010_5e9a8941
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76"
    family = "Mirai"
    file_name = "5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76"
    file_type = "elf"
    first_seen = "2026-12-31 06:16:01"
  condition:
    hash.sha256(0, filesize) == "5e9a8941fc1ad738d28122595409cebec228d07bada977785613f07853621d76"
}

rule MalwareBazaar_Mirai_011_6b12f91c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b12f91cb7846e61a050a2da89633a602371716b260e1cdc7832bd2a39c33618"
    family = "Mirai"
    file_name = "px86"
    file_type = "elf"
    first_seen = "2026-12-31 06:15:30"
  condition:
    hash.sha256(0, filesize) == "6b12f91cb7846e61a050a2da89633a602371716b260e1cdc7832bd2a39c33618"
}

rule MalwareBazaar_Mirai_012_e82dc40b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e82dc40b53388291b5c8e9e951d36429530485d79437ce1902b220f8f6867235"
    family = "Mirai"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-31 06:10:20"
  condition:
    hash.sha256(0, filesize) == "e82dc40b53388291b5c8e9e951d36429530485d79437ce1902b220f8f6867235"
}

rule MalwareBazaar_unknown_013_9e65e9f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f"
    family = "unknown"
    file_name = "9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f"
    file_type = "elf"
    first_seen = "2026-12-31 05:53:12"
  condition:
    hash.sha256(0, filesize) == "9e65e9f4dbcf44c0383d48805f177f34f1c87d2af57ee23f358f753cc8ad4c0f"
}

rule MalwareBazaar_Mirai_014_e8d11d6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028"
    family = "Mirai"
    file_name = "e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028"
    file_type = "elf"
    first_seen = "2026-12-31 05:45:10"
  condition:
    hash.sha256(0, filesize) == "e8d11d6f7ae4ace3f8b4db87114bbcfeea751ec518a8df2f265794d5e474c028"
}

rule MalwareBazaar_Mirai_015_be34a6c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6"
    family = "Mirai"
    file_name = "be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6"
    file_type = "elf"
    first_seen = "2026-12-31 05:44:47"
  condition:
    hash.sha256(0, filesize) == "be34a6c01a54f5f1da6c6658b261dfef97d5e42178acaaf2bec439021f7907a6"
}

rule MalwareBazaar_Mirai_016_af34eae0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a"
    family = "Mirai"
    file_name = "af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a"
    file_type = "elf"
    first_seen = "2026-12-31 05:44:26"
  condition:
    hash.sha256(0, filesize) == "af34eae068ffc6efb81e0520e396108b421bb0070264fe83c6d1d50296413b8a"
}

rule MalwareBazaar_Mirai_017_a943f8ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c"
    family = "Mirai"
    file_name = "a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c"
    file_type = "elf"
    first_seen = "2026-12-31 05:44:04"
  condition:
    hash.sha256(0, filesize) == "a943f8ec8d0bda4dcd3b736a6b2132f620baa31047179716aced0e43dbe86a9c"
}

rule MalwareBazaar_Hajime_018_79caf70c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa"
    family = "Hajime"
    file_name = "79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa"
    file_type = "elf"
    first_seen = "2026-12-31 05:34:48"
  condition:
    hash.sha256(0, filesize) == "79caf70c65d89f202837ba1bf39f9eee34e907fafbe317aa229b22486bfe88fa"
}

rule MalwareBazaar_unknown_019_264563de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "264563def4c44c6122fa9f6419fde31ee846c6e1b18bd0c081532664eefe7b2c"
    family = "unknown"
    file_name = "DTO-Launcher.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:32:20"
  condition:
    hash.sha256(0, filesize) == "264563def4c44c6122fa9f6419fde31ee846c6e1b18bd0c081532664eefe7b2c"
}

rule MalwareBazaar_unknown_020_2ebe04ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ebe04ae566c4932a9d5718c3ee59d92164384c86d285b732527d8b3cfb5daab"
    family = "unknown"
    file_name = "macho_2ebe04ae566c.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:28:11"
  condition:
    hash.sha256(0, filesize) == "2ebe04ae566c4932a9d5718c3ee59d92164384c86d285b732527d8b3cfb5daab"
}

rule MalwareBazaar_unknown_021_ccf69499
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593"
    family = "unknown"
    file_name = "ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:27:43"
  condition:
    hash.sha256(0, filesize) == "ccf69499a9876f30a5983cd08188607812889d6ad20bebfa502f7898326cd593"
}

rule MalwareBazaar_unknown_022_8e3f4e22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e3f4e221200e8705e8e20d015459c4244aa9e56c0aee46ab8fbe325de176bba"
    family = "unknown"
    file_name = "8e3f4e221200e870.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:23:54"
  condition:
    hash.sha256(0, filesize) == "8e3f4e221200e8705e8e20d015459c4244aa9e56c0aee46ab8fbe325de176bba"
}

rule MalwareBazaar_unknown_023_0c6cef2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c6cef2bf72ef142a442c797e3dbce1821626888702ba3e3332ae3885ec64af0"
    family = "unknown"
    file_name = "0c6cef2bf72ef142.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:23:47"
  condition:
    hash.sha256(0, filesize) == "0c6cef2bf72ef142a442c797e3dbce1821626888702ba3e3332ae3885ec64af0"
}

rule MalwareBazaar_unknown_024_5d6f85be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d6f85bed67a1c77be9679e89c8c3bc15a26e0e18887a848d03178bb139921d9"
    family = "unknown"
    file_name = "5d6f85bed67a1c77.bin"
    file_type = "elf"
    first_seen = "2026-12-31 05:23:40"
  condition:
    hash.sha256(0, filesize) == "5d6f85bed67a1c77be9679e89c8c3bc15a26e0e18887a848d03178bb139921d9"
}

rule MalwareBazaar_SNOWLIGHT_025_262f57d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "262f57d64b75b2833dfb723b9790e172eb103b627c98dd7427567c616f04d38c"
    family = "SNOWLIGHT"
    file_name = "262f57d64b75b283.bin"
    file_type = "macho"
    first_seen = "2026-12-31 05:23:33"
  condition:
    hash.sha256(0, filesize) == "262f57d64b75b2833dfb723b9790e172eb103b627c98dd7427567c616f04d38c"
}

rule MalwareBazaar_Mirai_026_48c0a488
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48c0a488ff8e3811f20221f50f3214441e709e665a61e9cc1f90ba7f1eb975de"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-31 05:16:03"
  condition:
    hash.sha256(0, filesize) == "48c0a488ff8e3811f20221f50f3214441e709e665a61e9cc1f90ba7f1eb975de"
}

rule MalwareBazaar_unknown_027_6e13b4cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5"
    family = "unknown"
    file_name = "6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5"
    file_type = "elf"
    first_seen = "2026-12-31 05:14:24"
  condition:
    hash.sha256(0, filesize) == "6e13b4cbfb0034dc8007d3746f7b43e95521cd748925fc7588cd0e2a2d2717d5"
}

rule MalwareBazaar_Mirai_028_f366f71c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4"
    family = "Mirai"
    file_name = "f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4"
    file_type = "elf"
    first_seen = "2026-12-31 05:13:49"
  condition:
    hash.sha256(0, filesize) == "f366f71cd4df307217781e7fc0988e196899f12082b9a375500c4a857066b2a4"
}

rule MalwareBazaar_Mirai_029_9923759c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c"
    family = "Mirai"
    file_name = "9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c"
    file_type = "elf"
    first_seen = "2026-12-31 05:13:07"
  condition:
    hash.sha256(0, filesize) == "9923759cc5b50bc818324d99f71631601dcec814793b780428a06705d264e19c"
}

rule MalwareBazaar_Mirai_030_1818c142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123"
    family = "Mirai"
    file_name = "1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123"
    file_type = "elf"
    first_seen = "2026-12-31 05:12:08"
  condition:
    hash.sha256(0, filesize) == "1818c14205c54c0b729cbfccce1d6ad908cf982ce322018a263516ea7ea53123"
}

rule MalwareBazaar_unknown_031_95679a86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95679a8678e8adfc959bb7d3db1969e820dc4eb4553e131be47000d3d0b39e01"
    family = "unknown"
    file_name = "Z-Library-latest.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:01:38"
  condition:
    hash.sha256(0, filesize) == "95679a8678e8adfc959bb7d3db1969e820dc4eb4553e131be47000d3d0b39e01"
}

rule MalwareBazaar_unknown_032_5e116086
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e1160869754542afc4fc993e2baa25f3fdec93f3c7740b93fc969f66c0f3e97"
    family = "unknown"
    file_name = "Z-Library-portable-latest.exe"
    file_type = "exe"
    first_seen = "2026-12-31 05:01:16"
  condition:
    hash.sha256(0, filesize) == "5e1160869754542afc4fc993e2baa25f3fdec93f3c7740b93fc969f66c0f3e97"
}

rule MalwareBazaar_unknown_033_8edd752e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8edd752e894fcd98e0d885e689e95da5c1538d910f70f76cdeb37c2a3cc76bc2"
    family = "unknown"
    file_name = "WindowsAraclari_v3.9.44.exe"
    file_type = "exe"
    first_seen = "2026-12-31 04:52:27"
  condition:
    hash.sha256(0, filesize) == "8edd752e894fcd98e0d885e689e95da5c1538d910f70f76cdeb37c2a3cc76bc2"
}

rule MalwareBazaar_Mirai_034_5c835f26
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca"
    family = "Mirai"
    file_name = "5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca"
    file_type = "elf"
    first_seen = "2026-12-31 04:42:55"
  condition:
    hash.sha256(0, filesize) == "5c835f262ab559de88556670c8accdc4436b2e873101718f72a41d758507ecca"
}

rule MalwareBazaar_Mirai_035_5b219c61
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a"
    family = "Mirai"
    file_name = "5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a"
    file_type = "elf"
    first_seen = "2026-12-31 04:42:31"
  condition:
    hash.sha256(0, filesize) == "5b219c61082b75aff1e07534a8afaead57e6bb14d0023fd403d74acf1909435a"
}

rule MalwareBazaar_Mirai_036_589e8334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac"
    family = "Mirai"
    file_name = "589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac"
    file_type = "elf"
    first_seen = "2026-12-31 04:42:08"
  condition:
    hash.sha256(0, filesize) == "589e8334a8e6b7cd410506ebf48cfad1eb1eac64e49f67109129e97d89e879ac"
}

rule MalwareBazaar_unknown_037_16a9d6d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16a9d6d5861929d370b4c2d37e4b27e8f019b860490e72d21c7cfe126341b542"
    family = "unknown"
    file_name = "pool-agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-31 04:34:23"
  condition:
    hash.sha256(0, filesize) == "16a9d6d5861929d370b4c2d37e4b27e8f019b860490e72d21c7cfe126341b542"
}

rule MalwareBazaar_unknown_038_8c21d6bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c21d6bc44ea9a6e76aa66a70f87edfd2acaa13947a08c133e7e27c26a9bd212"
    family = "unknown"
    file_name = "8c21d6bc44ea9a6e.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:37"
  condition:
    hash.sha256(0, filesize) == "8c21d6bc44ea9a6e76aa66a70f87edfd2acaa13947a08c133e7e27c26a9bd212"
}

rule MalwareBazaar_SNOWLIGHT_039_d08034a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d08034a9fa5ac5fcd346d8cb4972037e5c99347963752451cc4851f5b5f51ae4"
    family = "SNOWLIGHT"
    file_name = "d08034a9fa5ac5fc.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:30"
  condition:
    hash.sha256(0, filesize) == "d08034a9fa5ac5fcd346d8cb4972037e5c99347963752451cc4851f5b5f51ae4"
}

rule MalwareBazaar_SNOWLIGHT_040_266af2ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "266af2ee6a99d7f36f8a9f4a3ab2693fe12be02bc4858d5507f22b3fbbfe7e61"
    family = "SNOWLIGHT"
    file_name = "266af2ee6a99d7f3.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:19"
  condition:
    hash.sha256(0, filesize) == "266af2ee6a99d7f36f8a9f4a3ab2693fe12be02bc4858d5507f22b3fbbfe7e61"
}

rule MalwareBazaar_SNOWLIGHT_041_9e87b425
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e87b4258b7922a1a645d2899b34962892845fdf65598c73d69c36be70e5def4"
    family = "SNOWLIGHT"
    file_name = "9e87b4258b7922a1.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:13"
  condition:
    hash.sha256(0, filesize) == "9e87b4258b7922a1a645d2899b34962892845fdf65598c73d69c36be70e5def4"
}

rule MalwareBazaar_SNOWLIGHT_042_e1c913a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1c913a8eb4cb67ba7b6a246611b8a792b99d3e2f62d8f84ca3c2a0cb3f1dff7"
    family = "SNOWLIGHT"
    file_name = "e1c913a8eb4cb67b.bin"
    file_type = "macho"
    first_seen = "2026-12-31 04:24:06"
  condition:
    hash.sha256(0, filesize) == "e1c913a8eb4cb67ba7b6a246611b8a792b99d3e2f62d8f84ca3c2a0cb3f1dff7"
}

rule MalwareBazaar_unknown_043_525042c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "525042c924209379a398471c3dd114d10b2986a63bb886a32274a6ec9fb3eebf"
    family = "unknown"
    file_name = "525042c924209379.bin"
    file_type = "elf"
    first_seen = "2026-12-31 04:23:58"
  condition:
    hash.sha256(0, filesize) == "525042c924209379a398471c3dd114d10b2986a63bb886a32274a6ec9fb3eebf"
}

rule MalwareBazaar_Mirai_044_aca00ea2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f"
    family = "Mirai"
    file_name = "aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f"
    file_type = "elf"
    first_seen = "2026-12-31 04:13:20"
  condition:
    hash.sha256(0, filesize) == "aca00ea279f9d0cf207c331f13647d6b8c5a5ba9149f2793e8f016d4ab0b438f"
}

rule MalwareBazaar_Mirai_045_5e956810
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b"
    family = "Mirai"
    file_name = "5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b"
    file_type = "elf"
    first_seen = "2026-12-31 04:13:04"
  condition:
    hash.sha256(0, filesize) == "5e9568101c86fc7495231cc86d6f027104d7157c69ad73d2509ec6a062e5570b"
}

rule MalwareBazaar_Mirai_046_5db297c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e"
    family = "Mirai"
    file_name = "5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e"
    file_type = "elf"
    first_seen = "2026-12-31 04:12:08"
  condition:
    hash.sha256(0, filesize) == "5db297c027910ec1ae82ab382c185f79855f30c35e200f382ea3922f4d82498e"
}

rule MalwareBazaar_Mirai_047_1ec1a3c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c"
    family = "Mirai"
    file_name = "1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c"
    file_type = "elf"
    first_seen = "2026-12-31 04:11:30"
  condition:
    hash.sha256(0, filesize) == "1ec1a3c182d1b6c2d0f30de2a41ba2be33bf8e31bbd8000d574399ce65e1b98c"
}

rule MalwareBazaar_Mozi_048_0d5263c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35"
    family = "Mozi"
    file_name = "0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35"
    file_type = "elf"
    first_seen = "2026-12-31 04:11:04"
  condition:
    hash.sha256(0, filesize) == "0d5263c5c06d917f6fd5f18178d4987a4dfa56a3ed21644d8198ac63a3773b35"
}

rule MalwareBazaar_Mirai_049_0b9ba90d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152"
    family = "Mirai"
    file_name = "0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152"
    file_type = "elf"
    first_seen = "2026-12-31 04:10:41"
  condition:
    hash.sha256(0, filesize) == "0b9ba90d58881bcda70627d0d440412678b9e03d1095c13b144a591291297152"
}

rule MalwareBazaar_Mirai_050_888de217
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074"
    family = "Mirai"
    file_name = "888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074"
    file_type = "elf"
    first_seen = "2026-12-31 03:56:46"
  condition:
    hash.sha256(0, filesize) == "888de217fefd43386bfc0f032920b6204cdfead0cc58b2bcebca9d4c3e1a2074"
}

rule MalwareBazaar_Mirai_051_a527d434
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4"
    family = "Mirai"
    file_name = "a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4"
    file_type = "elf"
    first_seen = "2026-12-31 03:42:41"
  condition:
    hash.sha256(0, filesize) == "a527d434cc1e8be2b44683a4192cfc12eac9bfb59badffea4f795cc64020f8e4"
}

rule MalwareBazaar_unknown_052_77ba7d5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77ba7d5b76a85d76d8df2ed619a9c132b1d2f1b20dcf614db17b3eb360ea73cd"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-31 03:42:03"
  condition:
    hash.sha256(0, filesize) == "77ba7d5b76a85d76d8df2ed619a9c132b1d2f1b20dcf614db17b3eb360ea73cd"
}

rule MalwareBazaar_Mirai_053_6b60a5ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f"
    family = "Mirai"
    file_name = "6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f"
    file_type = "elf"
    first_seen = "2026-12-31 03:42:02"
  condition:
    hash.sha256(0, filesize) == "6b60a5ead0c8375ed79556459cd3358463e0e66c71ca1437987fc025105e606f"
}

rule MalwareBazaar_Mirai_054_0df66781
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940"
    family = "Mirai"
    file_name = "0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940"
    file_type = "elf"
    first_seen = "2026-12-31 03:41:10"
  condition:
    hash.sha256(0, filesize) == "0df667817dd6382857f6d769059b52974ccc3b4fd306d8b4728d2664630a1940"
}

rule MalwareBazaar_Mirai_055_0d24f07b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990"
    family = "Mirai"
    file_name = "0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990"
    file_type = "elf"
    first_seen = "2026-12-31 03:40:46"
  condition:
    hash.sha256(0, filesize) == "0d24f07b6db482f5c97514c83543f5c51c7079567627b49950aa73c3e21d9990"
}

rule MalwareBazaar_Prometei_056_1c89aad7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c89aad7740f9d49c06870de6890ea667f0d60722549e37b312acce47ad21774"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:40:06"
  condition:
    hash.sha256(0, filesize) == "1c89aad7740f9d49c06870de6890ea667f0d60722549e37b312acce47ad21774"
}

rule MalwareBazaar_Prometei_057_26fd67e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "26fd67e63e39cce6b0d7e26b4f009bf0756d58d65814dabf8d225d1aa7d488d3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:39:04"
  condition:
    hash.sha256(0, filesize) == "26fd67e63e39cce6b0d7e26b4f009bf0756d58d65814dabf8d225d1aa7d488d3"
}

rule MalwareBazaar_unknown_058_f77c0a35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f77c0a35077cb3ffabb44ecd858501ce86a1974e30a8bd6878df0f8f85ee77ab"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:38:04"
  condition:
    hash.sha256(0, filesize) == "f77c0a35077cb3ffabb44ecd858501ce86a1974e30a8bd6878df0f8f85ee77ab"
}

rule MalwareBazaar_unknown_059_972657aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "972657aa78b0f50c1eb34ed814036e6d727c1b81d15bce41314255e5e05e1b5a"
    family = "unknown"
    file_name = "8yi6vx.exe"
    file_type = "exe"
    first_seen = "2026-12-31 03:36:59"
  condition:
    hash.sha256(0, filesize) == "972657aa78b0f50c1eb34ed814036e6d727c1b81d15bce41314255e5e05e1b5a"
}

rule MalwareBazaar_Mirai_060_9419e64f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9419e64f9798c6b31c7255bc406b31c2270a3d33cfea3aed58a57b25833f4b6d"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-31 03:35:06"
  condition:
    hash.sha256(0, filesize) == "9419e64f9798c6b31c7255bc406b31c2270a3d33cfea3aed58a57b25833f4b6d"
}

rule MalwareBazaar_Prometei_061_f3935e2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3935e2ecb717da5d6ca05a19ffdd11598d0c15cb84420eeda9aad4b4abff644"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:35:04"
  condition:
    hash.sha256(0, filesize) == "f3935e2ecb717da5d6ca05a19ffdd11598d0c15cb84420eeda9aad4b4abff644"
}

rule MalwareBazaar_unknown_062_85e3b185
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34"
    family = "unknown"
    file_name = "85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34.exe"
    file_type = "exe"
    first_seen = "2026-12-31 03:32:51"
  condition:
    hash.sha256(0, filesize) == "85e3b185456e71f745586e5684902a042e2024515755d029607a1abc748c4d34"
}

rule MalwareBazaar_Mirai_063_6dbc4a5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6dbc4a5e8a211669ddcf575e02d60da07089beb0d958cbe56790463d98cd4b33"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-31 03:30:06"
  condition:
    hash.sha256(0, filesize) == "6dbc4a5e8a211669ddcf575e02d60da07089beb0d958cbe56790463d98cd4b33"
}

rule MalwareBazaar_unknown_064_8d00f3aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d00f3aa5849b8ceb37910a2bce42492eff6a63891eca0c452ad2be8babdfd5a"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-31 03:29:06"
  condition:
    hash.sha256(0, filesize) == "8d00f3aa5849b8ceb37910a2bce42492eff6a63891eca0c452ad2be8babdfd5a"
}

rule MalwareBazaar_unknown_065_2266f688
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2266f6882fd6504fcfaa1ec5027388711f6dffbbe4dc59e2056fa51a25a91695"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-31 03:28:06"
  condition:
    hash.sha256(0, filesize) == "2266f6882fd6504fcfaa1ec5027388711f6dffbbe4dc59e2056fa51a25a91695"
}

rule MalwareBazaar_Mirai_066_3c866bd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c866bd2d06d9cfcc96cb971cfce53528bb83b5545ba95f26da19515aabc19c6"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-31 03:28:04"
  condition:
    hash.sha256(0, filesize) == "3c866bd2d06d9cfcc96cb971cfce53528bb83b5545ba95f26da19515aabc19c6"
}

rule MalwareBazaar_unknown_067_283ec74f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "283ec74f748ae4cfed96bba0e3e76cd01e2bd90f3cdc4229317333881f8eaf6b"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:21:07"
  condition:
    hash.sha256(0, filesize) == "283ec74f748ae4cfed96bba0e3e76cd01e2bd90f3cdc4229317333881f8eaf6b"
}

rule MalwareBazaar_Mirai_068_5a94c55b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a94c55bd4ac6be41708eac161a5db380fa88fc5cef85a77a31111c6ddb92a27"
    family = "Mirai"
    file_name = "bot.arm7"
    file_type = "elf"
    first_seen = "2026-12-31 03:21:04"
  condition:
    hash.sha256(0, filesize) == "5a94c55bd4ac6be41708eac161a5db380fa88fc5cef85a77a31111c6ddb92a27"
}

rule MalwareBazaar_Mirai_069_23a6a7e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23a6a7e8746dff59db57405edad661a03e24730683a37d188c8e064c1b4e1914"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-31 03:19:05"
  condition:
    hash.sha256(0, filesize) == "23a6a7e8746dff59db57405edad661a03e24730683a37d188c8e064c1b4e1914"
}

rule MalwareBazaar_Mirai_070_8c661a70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c661a70c9f29ed7358f71db2683e18c9800e31bfee386ea4589f74b30090087"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-31 03:18:04"
  condition:
    hash.sha256(0, filesize) == "8c661a70c9f29ed7358f71db2683e18c9800e31bfee386ea4589f74b30090087"
}

rule MalwareBazaar_Mirai_071_a4786160
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a47861600ff70c126836dfcbb54cc63fcc219750a7e864a6230373f43d5d4801"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-31 03:13:07"
  condition:
    hash.sha256(0, filesize) == "a47861600ff70c126836dfcbb54cc63fcc219750a7e864a6230373f43d5d4801"
}

rule MalwareBazaar_unknown_072_2c63828d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c63828defd147b89ce743d4c8d8f2e72dff6ba17f4c7d27a9d70667e08aa771"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:13:04"
  condition:
    hash.sha256(0, filesize) == "2c63828defd147b89ce743d4c8d8f2e72dff6ba17f4c7d27a9d70667e08aa771"
}

rule MalwareBazaar_Mirai_073_aaae0b3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4"
    family = "Mirai"
    file_name = "aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4"
    file_type = "elf"
    first_seen = "2026-12-31 03:12:30"
  condition:
    hash.sha256(0, filesize) == "aaae0b3ef755c03800592af74c77cbaaec4f7812bf3b35141b3dd2aa90b501a4"
}

rule MalwareBazaar_Mirai_074_93975737
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c"
    family = "Mirai"
    file_name = "93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c"
    file_type = "elf"
    first_seen = "2026-12-31 03:12:11"
  condition:
    hash.sha256(0, filesize) == "93975737819eb27a526d8253a50cbd5b772a976dfd1fdb72559004f1d1e0492c"
}

rule MalwareBazaar_Mirai_075_55d6462d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143"
    family = "Mirai"
    file_name = "55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:20"
  condition:
    hash.sha256(0, filesize) == "55d6462d7a91ff91bd23bd9ea8441d479f0faeec557197b39897de1a851de143"
}

rule MalwareBazaar_Mirai_076_3e0682c2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e0682c2a98eb411a65564014fbc68fdca8c33ea37805ff30787c4e1f66f558d"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:16"
  condition:
    hash.sha256(0, filesize) == "3e0682c2a98eb411a65564014fbc68fdca8c33ea37805ff30787c4e1f66f558d"
}

rule MalwareBazaar_unknown_077_10788b14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10788b1494a1b05ea2422debd852b4b04853dea2104d225cea81d8f5d099ee22"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:14"
  condition:
    hash.sha256(0, filesize) == "10788b1494a1b05ea2422debd852b4b04853dea2104d225cea81d8f5d099ee22"
}

rule MalwareBazaar_Mirai_078_4d5d708b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d5d708b054a83cc7b3cf21c7044adfbcf6afd1e024c5eb19b2fe6045e02a3da"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:11"
  condition:
    hash.sha256(0, filesize) == "4d5d708b054a83cc7b3cf21c7044adfbcf6afd1e024c5eb19b2fe6045e02a3da"
}

rule MalwareBazaar_unknown_079_7508d185
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7508d18558426f724c87ab0827470ee6f748e0e4a5866c1b0ce7adbf509c4865"
    family = "unknown"
    file_name = "bot.aarch64"
    file_type = "elf"
    first_seen = "2026-12-31 03:10:08"
  condition:
    hash.sha256(0, filesize) == "7508d18558426f724c87ab0827470ee6f748e0e4a5866c1b0ce7adbf509c4865"
}

rule MalwareBazaar_Mirai_080_3389efd3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61"
    family = "Mirai"
    file_name = "3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61"
    file_type = "elf"
    first_seen = "2026-12-31 03:09:35"
  condition:
    hash.sha256(0, filesize) == "3389efd3182b4ee466302194694c8c15c7d5d3f3b82de4615486acf2298eff61"
}

rule MalwareBazaar_Mirai_081_1624db66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df"
    family = "Mirai"
    file_name = "1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df"
    file_type = "elf"
    first_seen = "2026-12-31 03:09:12"
  condition:
    hash.sha256(0, filesize) == "1624db66b690479d62d8808c9310df27459d767b0dc603311b2ee1cc0135c6df"
}

rule MalwareBazaar_Prometei_082_983d9bbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "983d9bbe7eee48f46cefb473787630c5be3db8edeb8b5d39326ee9c883fcc10e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 03:02:04"
  condition:
    hash.sha256(0, filesize) == "983d9bbe7eee48f46cefb473787630c5be3db8edeb8b5d39326ee9c883fcc10e"
}

rule MalwareBazaar_Prometei_083_2646214f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2646214feef7d600ffbbd7436a1ba58c5317b66e3a3be63e0b7f8c86a73a2a68"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-31 02:59:04"
  condition:
    hash.sha256(0, filesize) == "2646214feef7d600ffbbd7436a1ba58c5317b66e3a3be63e0b7f8c86a73a2a68"
}

rule MalwareBazaar_unknown_084_ff8cdbdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff8cdbdd9bde7f995e5f40e74ab988d97c8a81906278aa386d2c1e1b4e3f099c"
    family = "unknown"
    file_name = "agent"
    file_type = "sh"
    first_seen = "2026-12-31 02:56:09"
  condition:
    hash.sha256(0, filesize) == "ff8cdbdd9bde7f995e5f40e74ab988d97c8a81906278aa386d2c1e1b4e3f099c"
}

rule MalwareBazaar_unknown_085_33399f5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33399f5e51f74b0384719376849ee481511f63214bed3c5301c4f8d98d113dd5"
    family = "unknown"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-31 02:56:04"
  condition:
    hash.sha256(0, filesize) == "33399f5e51f74b0384719376849ee481511f63214bed3c5301c4f8d98d113dd5"
}

rule MalwareBazaar_Mirai_086_04d08a2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04d08a2d5dc1eb17303599bcc353374192c9c74777225944ea881ca005d354fd"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-31 02:52:05"
  condition:
    hash.sha256(0, filesize) == "04d08a2d5dc1eb17303599bcc353374192c9c74777225944ea881ca005d354fd"
}

rule MalwareBazaar_Mirai_087_551d78f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551d78f3d7b5d0a39c367b3a8ca0092a463f740e56c86948c11d0833b0d36bf7"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-31 02:51:06"
  condition:
    hash.sha256(0, filesize) == "551d78f3d7b5d0a39c367b3a8ca0092a463f740e56c86948c11d0833b0d36bf7"
}

rule MalwareBazaar_Mirai_088_278c6f2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "278c6f2da68b832c8d015683ff68fb3756e2dbfba947a40ae138268efebe6852"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-31 02:51:03"
  condition:
    hash.sha256(0, filesize) == "278c6f2da68b832c8d015683ff68fb3756e2dbfba947a40ae138268efebe6852"
}

rule MalwareBazaar_Mirai_089_97544518
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9754451828f38816636b1d6401c299cb4a6be4b05b5d418ea88684d53c8654da"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:11"
  condition:
    hash.sha256(0, filesize) == "9754451828f38816636b1d6401c299cb4a6be4b05b5d418ea88684d53c8654da"
}

rule MalwareBazaar_unknown_090_fe4c8f4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe4c8f4c276d3e743d1383dc20d5a1b99d1796db92beb51f69a1d223eda38dc6"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:09"
  condition:
    hash.sha256(0, filesize) == "fe4c8f4c276d3e743d1383dc20d5a1b99d1796db92beb51f69a1d223eda38dc6"
}

rule MalwareBazaar_Mirai_091_6c955eda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c955eda279b5c77d9be3935473ce5ea7a410f97af1f0e6746ab6049d74f68ff"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:06"
  condition:
    hash.sha256(0, filesize) == "6c955eda279b5c77d9be3935473ce5ea7a410f97af1f0e6746ab6049d74f68ff"
}

rule MalwareBazaar_Mirai_092_9b561ea8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b561ea862a0fa73cff400e6b28eede6a7e98c211fcd0a5d87a7e9984dc79fcb"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-31 02:49:04"
  condition:
    hash.sha256(0, filesize) == "9b561ea862a0fa73cff400e6b28eede6a7e98c211fcd0a5d87a7e9984dc79fcb"
}

rule MalwareBazaar_Redosdru_093_1f37cc1a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f37cc1a9ff2d433790915356e8f4db085f3831cc3d7830435c0bd767e1b6303"
    family = "Redosdru"
    file_name = "1f5846ddba46cbef85bc8dba847c7017"
    file_type = "exe"
    first_seen = "2026-12-31 02:49:01"
  condition:
    hash.sha256(0, filesize) == "1f37cc1a9ff2d433790915356e8f4db085f3831cc3d7830435c0bd767e1b6303"
}

rule MalwareBazaar_Mirai_094_a22f8362
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a22f8362aa87703bfc69432013c39d6a35377da601fb9e9224f8fba9780bdaa8"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-31 02:47:05"
  condition:
    hash.sha256(0, filesize) == "a22f8362aa87703bfc69432013c39d6a35377da601fb9e9224f8fba9780bdaa8"
}

rule MalwareBazaar_Mirai_095_8e7fe148
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e7fe14897e49fb87d812835c77ded76fbb5c2824c37a0957984a196bc6bd7d0"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-31 02:46:06"
  condition:
    hash.sha256(0, filesize) == "8e7fe14897e49fb87d812835c77ded76fbb5c2824c37a0957984a196bc6bd7d0"
}

rule MalwareBazaar_Mirai_096_f8ed9c8e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8ed9c8e191b30a76ab75ea209a9801ef9aa0fe3e28eba89f5cdcda935659111"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-31 02:46:04"
  condition:
    hash.sha256(0, filesize) == "f8ed9c8e191b30a76ab75ea209a9801ef9aa0fe3e28eba89f5cdcda935659111"
}

rule MalwareBazaar_Mirai_097_c7c5e9b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7c5e9b23f7b1f8932006c48adce0667338574bba46e754c171828dab2c83115"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-31 02:43:04"
  condition:
    hash.sha256(0, filesize) == "c7c5e9b23f7b1f8932006c48adce0667338574bba46e754c171828dab2c83115"
}

rule MalwareBazaar_unknown_098_9f9f6bd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f9f6bd249ab3e9de822d7bb7e50a8239e7877b6030c8707de8438e9191d05c0"
    family = "unknown"
    file_name = "macho_9f9f6bd249ab.bin"
    file_type = "macho"
    first_seen = "2026-12-31 02:42:28"
  condition:
    hash.sha256(0, filesize) == "9f9f6bd249ab3e9de822d7bb7e50a8239e7877b6030c8707de8438e9191d05c0"
}

rule MalwareBazaar_Mirai_099_b8ebb575
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8ebb575978e464e612c7587fb8022879320560f5a6be9822bbceb5030e5e9ad"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-31 02:40:09"
  condition:
    hash.sha256(0, filesize) == "b8ebb575978e464e612c7587fb8022879320560f5a6be9822bbceb5030e5e9ad"
}

rule MalwareBazaar_Mirai_100_51cedc31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51cedc313128e5ef8c4705f9d3476cd94f27a9f872d429d169252f646823aa27"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-31 02:40:06"
  condition:
    hash.sha256(0, filesize) == "51cedc313128e5ef8c4705f9d3476cd94f27a9f872d429d169252f646823aa27"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
