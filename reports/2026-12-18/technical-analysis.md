# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-18

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 675 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 675 |
| Unique family labels | 6 |
| Unique file types | 8 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 53 |
| Mirai | 33 |
| Prometei | 10 |
| ConnectWise | 2 |
| RemcosRAT | 1 |
| Expiro | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 87 |
| gz | 3 |
| exe | 2 |
| msi | 2 |
| js | 2 |
| sh | 2 |
| apk | 1 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `bbe2da210001aa45`

| Field | Value |
|---|---|
| SHA-256 | `bbe2da210001aa458ac5d3d2fe48781b8f6ad48b816c3628e96d1dc1d61e93b6` |
| Family label | `unknown` |
| File name | `svc_ah_safe.exe` |
| File type | `exe` |
| First seen | `2026-12-18 05:34:23` |
| Reporter | `DoberGroup` |
| Tags | `exe, loader, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `85890e54e50714be1801e27459ef7391` |
| SHA-1 | `d1f0745476281555e0e1749747e0ab0ecce39e32` |
| SHA-256 | `bbe2da210001aa458ac5d3d2fe48781b8f6ad48b816c3628e96d1dc1d61e93b6` |
| SHA3-384 | `53bc8d56de68b12ff48cae748e5e2051d58b505671e7248d48e8b49d3f2182582605daa8de823e48812e7224eff6b2e2` |
| IMPHASH | `02ae9d29fa35078360de0c3f2cdbac38` |
| TLSH | `T12693B6B9F6935236C1E2437AA56A85E1F23DF8ED3B0107697549D13C2F269B00A3B49C` |
| SSDEEP | `768:JBe0cLG6V0uwI1GoGYTZZyBxrEOMcQUW33333VeV5kf+LHO1SumzuVxK9N:JBdw0uwZwjDwQUW33333Ua+LRuVxYN` |
| ICON-DHASH | `70e8d4f2b2f0c871` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_bbe2da21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbe2da210001aa458ac5d3d2fe48781b8f6ad48b816c3628e96d1dc1d61e93b6"
    family = "unknown"
    file_name = "svc_ah_safe.exe"
    file_type = "exe"
    first_seen = "2026-12-18 05:34:23"
  condition:
    hash.sha256(0, filesize) == "bbe2da210001aa458ac5d3d2fe48781b8f6ad48b816c3628e96d1dc1d61e93b6"
}
```

### Sample 2: `363da37ea8c885be`

| Field | Value |
|---|---|
| SHA-256 | `363da37ea8c885be608e92ee304c7e9b20ddd40b371504a22d1d6847dc2443dc` |
| Family label | `unknown` |
| File name | `ZwnNY1j74Kk5.apk` |
| File type | `apk` |
| First seen | `2026-12-18 04:57:21` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41f76bcc38ec03a25bf8e8935dca8f4d` |
| SHA-1 | `81e67b2f8a225eca4ffd55d9d7a6ba88bb501510` |
| SHA-256 | `363da37ea8c885be608e92ee304c7e9b20ddd40b371504a22d1d6847dc2443dc` |
| SHA3-384 | `e2d7b63889937efbea0db5de41928de18a73bc6ea882f9d51250a19f9ccc8f4d28fd5c0162d7e89b3d293dfea290f911` |
| TLSH | `T14A4733CBB916BD77C93745FC18BB26151A3ECA4543A4838F84999B1D282B1D0B33D8DB` |
| SSDEEP | `393216:YesV4tootCYPU33+n5H+tJJTRt4hLF/gqEMtzMa7A7jRfk+RDRg2SkxgQ:yVBECd33M5YJtt4lVgqEMpc791ZFaQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_363da37e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "363da37ea8c885be608e92ee304c7e9b20ddd40b371504a22d1d6847dc2443dc"
    family = "unknown"
    file_name = "ZwnNY1j74Kk5.apk"
    file_type = "apk"
    first_seen = "2026-12-18 04:57:21"
  condition:
    hash.sha256(0, filesize) == "363da37ea8c885be608e92ee304c7e9b20ddd40b371504a22d1d6847dc2443dc"
}
```

### Sample 3: `aac87efea5de5c7a`

| Field | Value |
|---|---|
| SHA-256 | `aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6` |
| Family label | `unknown` |
| File name | `aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6.exe` |
| File type | `dll` |
| First seen | `2026-12-18 04:52:51` |
| Reporter | `Tuxxin` |
| Tags | `dll, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3c0d70ce96d265c68f99c95d12538ef` |
| SHA-1 | `d2527492a08eb867d0566328afeff29c3b42e27a` |
| SHA-256 | `aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6` |
| SHA3-384 | `82a47fc2dfd030ffb0ea40e8c82b6cedec5b6d4565d13f93f5e246a3916550b23038acc681c3b0b6e4fcf4252eebb3cb` |
| IMPHASH | `d7048ce9689e0807c9d7a283e5a76c85` |
| TLSH | `T190663301AC90D873CC72B8304677A6E1DE1D702DC974DE4F2B8D1579DB21EB1A11AEAB` |
| SSDEEP | `196608:cltjGeYe2tscXqXQ8NVDcaOVGeIU+ikCt5C9:cltSeYeSqXV3QaOV7U9CHC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_aac87efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6"
    family = "unknown"
    file_name = "aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6.exe"
    file_type = "dll"
    first_seen = "2026-12-18 04:52:51"
  condition:
    hash.sha256(0, filesize) == "aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6"
}
```

### Sample 4: `854698c1ee6eb7a6`

| Field | Value |
|---|---|
| SHA-256 | `854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3` |
| Family label | `ConnectWise` |
| File name | `854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3.msi` |
| File type | `msi` |
| First seen | `2026-12-18 04:51:15` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ce3bfa8f2d817c7398bbff0e506d307` |
| SHA-1 | `ae8209d2b9d68d3f1b91eeff6b2dccf74a108e58` |
| SHA-256 | `854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3` |
| SHA3-384 | `3d8bcc7041549522235ceeb6cc7f04a1fda36e2379e7d20135759a5f34c62c3380c81f583e17915f5611d2509696e246` |
| TLSH | `T1D5D623226AFD8598F8F39F34F93AA9A5853AFC248D62C01F1755780E1972B418673373` |
| SSDEEP | `393216:icVPOBd+cVPOZcVPOscVPOycVPOecVPOCcVPOc:icVmBd+cVmZcVmscVmycVmecVmCcVmc` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_004_854698c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3"
    family = "ConnectWise"
    file_name = "854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3.msi"
    file_type = "msi"
    first_seen = "2026-12-18 04:51:15"
  condition:
    hash.sha256(0, filesize) == "854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3"
}
```

### Sample 5: `4ffb61641c605fd2`

| Field | Value |
|---|---|
| SHA-256 | `4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7` |
| Family label | `ConnectWise` |
| File name | `4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7.msi` |
| File type | `msi` |
| First seen | `2026-12-18 04:51:08` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0734414991a08a70e4d34ff17b33c50e` |
| SHA-1 | `fe4b5e3f492d981cce48cefefdf1606b42b83d4d` |
| SHA-256 | `4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7` |
| SHA3-384 | `3eeb101ab144cda36530590ff99aad54be60b666aa447e8d753a714b7145b3d6e90042e9338dfd6dd03e97dbbc8418a4` |
| TLSH | `T17DD623226AFD8599F8F39F34F93A99A5853AFC248D62C01F1719780E1972B418673373` |
| SSDEEP | `393216:fcVPOBdwcVPOZcVPOZcVPOtcVPOwcVPOjcVPOU:fcVmBdwcVmZcVmZcVmtcVmwcVmjcVmU` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_005_4ffb6164
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7"
    family = "ConnectWise"
    file_name = "4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7.msi"
    file_type = "msi"
    first_seen = "2026-12-18 04:51:08"
  condition:
    hash.sha256(0, filesize) == "4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7"
}
```

### Sample 6: `1b3da46f0c884aba`

| Field | Value |
|---|---|
| SHA-256 | `1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289` |
| Family label | `Mirai` |
| File name | `1b3da46f0c884aba.bin` |
| File type | `elf` |
| First seen | `2026-12-18 04:23:46` |
| Reporter | `Tuxxin` |
| Tags | `elf, gafgyt, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4a7000149834b5cb78142a339618d70` |
| SHA-1 | `83125aa7f398ecfb662b9a2b354310d95fb559f9` |
| SHA-256 | `1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289` |
| SHA3-384 | `9b9cd60099437e24f960ae23927baa60ff9bfd9f4ee4b5544a55533c7866e810e943779e83981152f4d9d87c83723999` |
| TLSH | `T1F214390ABF610FFBD86FCD3786BD1B46248C554322A83B753A74C918F64A24B5AD3874` |
| SSDEEP | `3072:y5VrauxkzZPtQOMlqfVSuDXWjSSrC2Xdi4hFCB0CHqe3GP:ybk1tMlqf5J2tfFCye3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_1b3da46f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289"
    family = "Mirai"
    file_name = "1b3da46f0c884aba.bin"
    file_type = "elf"
    first_seen = "2026-12-18 04:23:46"
  condition:
    hash.sha256(0, filesize) == "1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289"
}
```

### Sample 7: `6f7443423bd9b54f`

| Field | Value |
|---|---|
| SHA-256 | `6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305` |
| Family label | `RemcosRAT` |
| File name | `PETRONAS Chemicals Group Berhad.js` |
| File type | `js` |
| First seen | `2026-12-18 03:27:04` |
| Reporter | `threatcat_ch` |
| Tags | `js, RemcosRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `704a037c582aeb2d86905a03c57dcf67` |
| SHA-1 | `fbcb63abe5efae661563867eeb5d8b4d236bee3d` |
| SHA-256 | `6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305` |
| SHA3-384 | `6806e64c0f9dccffb967b51f34415d808248a4e8aa17d911b09cc6d223785702f5d2ec062805004eab729158eb3724a1` |
| TLSH | `T13233318683C58349C1401AD44905AAFB94F0A4338EBDD458778DE9DFFBADD00B8EE766` |
| SSDEEP | `768:jX0Nh7P9HeF4x0PCJDj+uxDDgs1tuIfpzIWI/WK8oa9VqTh2K763PNi5UNxbu5Vj:r0a4YCJxDc9u0/WzEH2375u54TTRW` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_007_6f744342
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305"
    family = "RemcosRAT"
    file_name = "PETRONAS Chemicals Group Berhad.js"
    file_type = "js"
    first_seen = "2026-12-18 03:27:04"
  condition:
    hash.sha256(0, filesize) == "6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305"
}
```

### Sample 8: `1bf308c89f31e5df`

| Field | Value |
|---|---|
| SHA-256 | `1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd` |
| Family label | `Mirai` |
| File name | `1bf308c89f31e5df.bin` |
| File type | `elf` |
| First seen | `2026-12-18 03:24:48` |
| Reporter | `Tuxxin` |
| Tags | `elf, gafgyt, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `05281e2537647a9f89766e5da8a65c7d` |
| SHA-1 | `79a7e94845fbb6841827d2f1f54da96b0a8e9131` |
| SHA-256 | `1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd` |
| SHA3-384 | `7a0d5bd1759c694016fe819df9c3c5d6c5cc05f70b9875d858a4a07c962dfb802907da0cc76f7bc11e7de93fc397e4a1` |
| TLSH | `T1E9F36D21797A1D1BC9C464BA11F74331F2F2678920B8DA1E7DE20E8DEF642503257AF9` |
| SSDEEP | `3072:HAFHjhdTYj//P66atgErPwI7cm8M+igcpCa:HgnY2qErPGmx+igta` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_1bf308c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd"
    family = "Mirai"
    file_name = "1bf308c89f31e5df.bin"
    file_type = "elf"
    first_seen = "2026-12-18 03:24:48"
  condition:
    hash.sha256(0, filesize) == "1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd"
}
```

### Sample 9: `289bf09fbc858a4c`

| Field | Value |
|---|---|
| SHA-256 | `289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa` |
| Family label | `Expiro` |
| File name | `RFQ  from JDW GROUP -# J-230512-31246 - 111553 - 3124.js` |
| File type | `js` |
| First seen | `2026-12-18 03:20:06` |
| Reporter | `nat` |
| Tags | `Expiro, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9a6205d3a2f9bb88e8f2cbed2c0ad97` |
| SHA-1 | `b7aeebdac058845262e85838b9f7edf9ff28fd2e` |
| SHA-256 | `289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa` |
| SHA3-384 | `449a76df572ebf946aae94fe15177015855e6eedfa478078d76b9f168a8b5fe910feb4d1c5c018423e8c8140ae7c8783` |
| TLSH | `T13CE5234787F2D8C625E98934739F8A1CEC7D12CED5995469364CB0C11BE93826C8BCEB` |
| SSDEEP | `49152:+a8QT1+HS2kTxNLDkrb3+ruF6DOWqUSmaDBxBuH75hbydxqPKQhb:3` |

#### Technical Assessment

- The sample is tracked as `Expiro` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Expiro_009_289bf09f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa"
    family = "Expiro"
    file_name = "RFQ  from JDW GROUP -# J-230512-31246 - 111553 - 3124.js"
    file_type = "js"
    first_seen = "2026-12-18 03:20:06"
  condition:
    hash.sha256(0, filesize) == "289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa"
}
```

### Sample 10: `fe6a94bc844cd2ee`

| Field | Value |
|---|---|
| SHA-256 | `fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 03:02:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b618adb1b6de5067060b985543a14344` |
| SHA-1 | `29fde353c5d41f4c636f421fbf1c3369350cdea6` |
| SHA-256 | `fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84` |
| SHA3-384 | `ef6e681fd19654b42d1f1305d67296c70c8552500f61db3da8c00257bc594d1db18080251e5064469612d34974554ebc` |
| TLSH | `T18DC59E0BF57144ACD5AACC38874FD073E624B8954156762B3FC09B102F7AE669F0DBA2` |
| SSDEEP | `49152:Uuanr91rSlTKtPVFJ5s6kVA7dt1wIU6iAkfyDvw6m:bg94WVj5+VK1P+A6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_fe6a94bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 03:02:04"
  condition:
    hash.sha256(0, filesize) == "fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84"
}
```

### Sample 11: `a1c11e9105e5a9cc`

| Field | Value |
|---|---|
| SHA-256 | `a1c11e9105e5a9cc8d7760abced9ce42d12cbcd36d9eceba128bf89a8fcdefe7` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 02:58:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9aeb62b73441f7809aed3b068eb5be45` |
| SHA-1 | `f3cb812d17c848f9ab596de17112efe7eefed85b` |
| SHA-256 | `a1c11e9105e5a9cc8d7760abced9ce42d12cbcd36d9eceba128bf89a8fcdefe7` |
| SHA3-384 | `587ee15f9e288b5afad2b9e09b703f6d8ddc6af8a7a85d7241176e3930ccbf46d5d41471c3c20c65a49acf84fae68a78` |
| TLSH | `T170556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSk:SDjxB4m5n8XlaPWi+d+a4TjxQP4K` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_011_a1c11e91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1c11e9105e5a9cc8d7760abced9ce42d12cbcd36d9eceba128bf89a8fcdefe7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 02:58:03"
  condition:
    hash.sha256(0, filesize) == "a1c11e9105e5a9cc8d7760abced9ce42d12cbcd36d9eceba128bf89a8fcdefe7"
}
```

### Sample 12: `00f56eab7367e278`

| Field | Value |
|---|---|
| SHA-256 | `00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602` |
| Family label | `unknown` |
| File name | `00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:42:35` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `623f90af0df501bec89df8bc4664f254` |
| SHA-1 | `1713ed11d62a67ad9bcaa11ab00d584e5e033e19` |
| SHA-256 | `00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602` |
| SHA3-384 | `3be757255f088199e7d3737e934d9905f9bad06cc7b1fde457bba33051219581222becb74145e7d7e52c5f2ac536c628` |
| TLSH | `T10E123047A2D0CE3FC8D953384467122472B794BEDF629713064815B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6FH5ML09V1J9G8Ymv+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHaZMWT1YmmhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_00f56eab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602"
    family = "unknown"
    file_name = "00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:42:35"
  condition:
    hash.sha256(0, filesize) == "00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602"
}
```

### Sample 13: `5e495a4bc9c2ad85`

| Field | Value |
|---|---|
| SHA-256 | `5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450` |
| Family label | `unknown` |
| File name | `5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:41:12` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9415d5bc1f561efa5226b44fa314926a` |
| SHA-1 | `a329167dc46d130286db5383383d9c2e4c3ec299` |
| SHA-256 | `5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450` |
| SHA3-384 | `fc9c3ed04177826f10144cd88a19232a244bc1c3ab39af0e152cbe7964513f780d651c9dac496a47e8252d8accb7049d` |
| TLSH | `T143E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw31JheuhiB5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbFJhAfZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_5e495a4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450"
    family = "unknown"
    file_name = "5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:41:12"
  condition:
    hash.sha256(0, filesize) == "5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450"
}
```

### Sample 14: `a7a0935d8ceba217`

| Field | Value |
|---|---|
| SHA-256 | `a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2` |
| Family label | `unknown` |
| File name | `a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:41:08` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `faf3053b5b3bac7cc72d65dc9c688c04` |
| SHA-1 | `9ffa0dfcb944e5e4e784a05c345fbb57b1535f93` |
| SHA-256 | `a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2` |
| SHA3-384 | `40cfb3671fe7718dc08af3b83100ced1193b5562c22e794a34131918aee26dd4b60e9ebeaccdf4ddd4a4b2ea7516f2fc` |
| TLSH | `T118123047A2D0CE3FC8D9533844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6pH5ML09V1J9G8Ymje+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHqZMWT1YmnhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_a7a0935d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2"
    family = "unknown"
    file_name = "a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:41:08"
  condition:
    hash.sha256(0, filesize) == "a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2"
}
```

### Sample 15: `58e0ce880d6bdb7f`

| Field | Value |
|---|---|
| SHA-256 | `58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d` |
| Family label | `unknown` |
| File name | `58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:41:02` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `696c43ff5b69e96a06696606476ef809` |
| SHA-1 | `9b6ce8e26d0e9467fe97eb6ae8f8670babf6162d` |
| SHA-256 | `58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d` |
| SHA3-384 | `b3d4eaeeab3564c996f28922d8a063f97411a295d3b81b855b0e2076fc1daa8ff071add644d9d84b701c3f464c1c06aa` |
| TLSH | `T1C5E13482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScshNLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv2g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_58e0ce88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d"
    family = "unknown"
    file_name = "58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:41:02"
  condition:
    hash.sha256(0, filesize) == "58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d"
}
```

### Sample 16: `32792431e2f7adb8`

| Field | Value |
|---|---|
| SHA-256 | `32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009` |
| Family label | `unknown` |
| File name | `32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:38:46` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3abe6ef1e119a3c727bb51d8b9ed4a8b` |
| SHA-1 | `1da3719de83d52cfc56fcc14d716728491ea3eb5` |
| SHA-256 | `32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009` |
| SHA3-384 | `e54014f54512ceb7f90f328426cb08053c90b1f4db5be0a0241a6a84ad5b65462fb18a3491f0a211bcb089fc4d18f696` |
| TLSH | `T17BE17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3PJheuhifX5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb/JhARZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_32792431
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009"
    family = "unknown"
    file_name = "32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:46"
  condition:
    hash.sha256(0, filesize) == "32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009"
}
```

### Sample 17: `fe0c261b4c062d27`

| Field | Value |
|---|---|
| SHA-256 | `fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940` |
| Family label | `unknown` |
| File name | `fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:38:42` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82ef65416dc20d3d2d5c7e9c93baf5d4` |
| SHA-1 | `3f9074cc5acf9f2171d2b4824102290fb5d33934` |
| SHA-256 | `fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940` |
| SHA3-384 | `094f10d6f97f73fcac59b29775dddd890582c971f5e71c1d760b81d4748b6976c58a856ec097d3ab975304a62aa5b002` |
| TLSH | `T14EE17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3wJheuhiP5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbAJhAhZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_fe0c261b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940"
    family = "unknown"
    file_name = "fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:42"
  condition:
    hash.sha256(0, filesize) == "fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940"
}
```

### Sample 18: `6c3bdb4b4e682364`

| Field | Value |
|---|---|
| SHA-256 | `6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832` |
| Family label | `unknown` |
| File name | `6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:38:37` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a58855de812f661af48407bb3fe481b3` |
| SHA-1 | `596666a41ff645548f2313c85fc07db7c3a2a4c9` |
| SHA-256 | `6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832` |
| SHA3-384 | `e804235f965b1da3062ef15b263302d15b7f3bb3440482992810d1f25f8ae5a154575413ae761b4d561039f477f833ba` |
| TLSH | `T1D6E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3IJheuhip5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbYJhAHZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_6c3bdb4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832"
    family = "unknown"
    file_name = "6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:37"
  condition:
    hash.sha256(0, filesize) == "6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832"
}
```

### Sample 19: `db4bc9d38d505acf`

| Field | Value |
|---|---|
| SHA-256 | `db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e` |
| Family label | `unknown` |
| File name | `db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:38:33` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa1a36447eecb9e7ad982eab420e43ab` |
| SHA-1 | `340116801ae28a2e810a11cfee298cede7a25868` |
| SHA-256 | `db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e` |
| SHA3-384 | `0f52c76b46b1b4f118db58fe238f1e4f119cf8f0eda1550c070993d1b711b6975950af7706b174ac16b80e19d53343cd` |
| TLSH | `T11BE18217E2E2CD32D8D0137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3xJheuhiR5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbBJhAvZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_db4bc9d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e"
    family = "unknown"
    file_name = "db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:33"
  condition:
    hash.sha256(0, filesize) == "db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e"
}
```

### Sample 20: `1c12974eba3837c6`

| Field | Value |
|---|---|
| SHA-256 | `1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e` |
| Family label | `unknown` |
| File name | `1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:37:42` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e808f6fb8c73be3ff9c59e272ad1b024` |
| SHA-1 | `e87cdb4b476574c808594b1b43206c4e8f31ba8f` |
| SHA-256 | `1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e` |
| SHA3-384 | `2000a0a74422d1393e247c8592336c00b5a8d094167e20695e425143dd9f74336c001cbe23c78b050a7db16797ab4fcc` |
| TLSH | `T185123047A2D0CE3FC8D953384467122472B794BEDF629713064815B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6hH5ML09V1J9G8YmE+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHyZMWT1YmlhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_1c12974e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e"
    family = "unknown"
    file_name = "1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:37:42"
  condition:
    hash.sha256(0, filesize) == "1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e"
}
```

### Sample 21: `cb2e8dcc237c5675`

| Field | Value |
|---|---|
| SHA-256 | `cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7` |
| Family label | `unknown` |
| File name | `cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:37:38` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `66a1e54df5b2d6c9631d21c0111c3fcb` |
| SHA-1 | `b3cf005fa390f5ddc85ce373e29bf51b76f1be44` |
| SHA-256 | `cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7` |
| SHA3-384 | `22352b2db3625cee6e9586f675979d4e6e2c5685d57b8791b30a4b3d7ae30176b0bf266f5b33c37a3af224bc778c0246` |
| TLSH | `T1DE124047A2D0CE3FC8D9533844A7122472B394BEDF629713064815B53F427E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6RH5ML09V1J9G8Ymx+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHCZMWT1YmchrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_cb2e8dcc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7"
    family = "unknown"
    file_name = "cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:37:38"
  condition:
    hash.sha256(0, filesize) == "cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7"
}
```

### Sample 22: `9149b48475f4df3e`

| Field | Value |
|---|---|
| SHA-256 | `9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575` |
| Family label | `unknown` |
| File name | `9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:37:33` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e52f4010464ee4ca231b4bbdec89a554` |
| SHA-1 | `84f12cb0181d1d608dac7130a456ad4ca0f3e9a5` |
| SHA-256 | `9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575` |
| SHA3-384 | `4d6a6fc79b724d44eaf24785a11211a9e5426b8bada26abd81cac57c834acd45b665855e75e9516b52c738489b759ec8` |
| TLSH | `T140E13382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsyLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv3g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_9149b484
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575"
    family = "unknown"
    file_name = "9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:37:33"
  condition:
    hash.sha256(0, filesize) == "9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575"
}
```

### Sample 23: `28dca19d5d1678b4`

| Field | Value |
|---|---|
| SHA-256 | `28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5` |
| Family label | `unknown` |
| File name | `28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:36:02` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a55678fe654aea4f0f0d1fbe7cff5586` |
| SHA-1 | `a4cf1d23a874793b2a286367ba32db909f29844c` |
| SHA-256 | `28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5` |
| SHA3-384 | `ddba4ddb00427c61768363277ff137d88d8aec652465d8a5c26b56bd714de7c7a375348c0979d56bcdc519069cd67b01` |
| TLSH | `T175E13482BDD6CE3BCCA9627A1673C6203372C951AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScssLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv5g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_28dca19d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5"
    family = "unknown"
    file_name = "28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:36:02"
  condition:
    hash.sha256(0, filesize) == "28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5"
}
```

### Sample 24: `3e0852a749b2e32c`

| Field | Value |
|---|---|
| SHA-256 | `3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488` |
| Family label | `unknown` |
| File name | `3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488` |
| File type | `gz` |
| First seen | `2026-12-18 02:35:31` |
| Reporter | `chka` |
| Tags | `archive, gz, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3659329ed9e43b91055d11a8cfe5a5d` |
| SHA-1 | `ec3b306e63f1e6b43311602098dffd6afc3a018e` |
| SHA-256 | `3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488` |
| SHA3-384 | `141717255371f3f3943c2e10761aa045097e809fcd7749f71ffaa8f99ccbdaa3eb87522f88d3408df98aa4f72661491b` |
| TLSH | `T14D063353593FCDAC4F8811738DE145C8567236F828A404723C6AAB259B4B74BB7FF4A2` |
| SSDEEP | `98304:S/uWIK0xpivSVlWtOLte6eQqlkj4z4EkyfCT:S/TIK0tuQqs4UEkym` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_3e0852a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488"
    family = "unknown"
    file_name = "3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488"
    file_type = "gz"
    first_seen = "2026-12-18 02:35:31"
  condition:
    hash.sha256(0, filesize) == "3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488"
}
```

### Sample 25: `92ec15dc9dd5cf04`

| Field | Value |
|---|---|
| SHA-256 | `92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e` |
| Family label | `unknown` |
| File name | `92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:33:43` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c555e693ae263ab2fdecc60bdd5663a5` |
| SHA-1 | `755c4731087e48a27f76c907a87a7d64b4ffa0ce` |
| SHA-256 | `92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e` |
| SHA3-384 | `b05837e58b36752455eed73fbd5f3b156526b4874a0003a35f8f578544b63fd5795b94ff22929942b42b7fa2e1dc4d85` |
| TLSH | `T1D0E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3lJheuhi25Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbVJhAgZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_92ec15dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e"
    family = "unknown"
    file_name = "92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:43"
  condition:
    hash.sha256(0, filesize) == "92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e"
}
```

### Sample 26: `2f7ef22e3e20b524`

| Field | Value |
|---|---|
| SHA-256 | `2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf` |
| Family label | `unknown` |
| File name | `2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:33:37` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a5847d8ff17dd2853ea1741ad5342030` |
| SHA-1 | `e36b983f7ec8f72a45f93fdd0920b561f462a750` |
| SHA-256 | `2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf` |
| SHA3-384 | `198e9476d96d152af1a4b1ac658697cac168301fe51cc53014290c33dd658d50012979428e278f7b19c54d5a63bcf02c` |
| TLSH | `T15AE12382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsgGLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvSg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_2f7ef22e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf"
    family = "unknown"
    file_name = "2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:37"
  condition:
    hash.sha256(0, filesize) == "2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf"
}
```

### Sample 27: `2e7cf99f526eca70`

| Field | Value |
|---|---|
| SHA-256 | `2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4` |
| Family label | `unknown` |
| File name | `2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:33:33` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a07fca8b7bc491ea4eee1d429276576c` |
| SHA-1 | `7c410089805e621573c067b7fa59d7444ac79e05` |
| SHA-256 | `2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4` |
| SHA3-384 | `9b77227a626f8fedb24aa3d3acd2c0198b380406951071ab24d72d9d0eccf00992a0a2649ef07b115124636f94be515e` |
| TLSH | `T1D3E17217E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3PJheuhiP5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb/JhAhZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_2e7cf99f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4"
    family = "unknown"
    file_name = "2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:33"
  condition:
    hash.sha256(0, filesize) == "2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4"
}
```

### Sample 28: `825df3148386f47f`

| Field | Value |
|---|---|
| SHA-256 | `825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1` |
| Family label | `unknown` |
| File name | `825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:33:28` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6505bcaa642248c5caf9882843efd321` |
| SHA-1 | `3b70eb86b791893181b55fe6785d0c19da1b60d7` |
| SHA-256 | `825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1` |
| SHA3-384 | `c38c54059ec7793bbb013acf7e5889ab3fadb3cc067591e1c9f4192508b39f34cac61781c0276ebbb4849dd1ed32f8d4` |
| TLSH | `T1CDE17117E2E2CD32D8D4177E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3UJheuhiY5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbkJhAuZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_825df314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1"
    family = "unknown"
    file_name = "825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:28"
  condition:
    hash.sha256(0, filesize) == "825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1"
}
```

### Sample 29: `f62dd97747a78e22`

| Field | Value |
|---|---|
| SHA-256 | `f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3` |
| Family label | `unknown` |
| File name | `f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:32:28` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6c0cb3987b9001dd2015ef6b9f70b4dc` |
| SHA-1 | `557f3d8c9a61a9716d0e8fefe50f7ebaa67c4571` |
| SHA-256 | `f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3` |
| SHA3-384 | `557a4456aef877655071c743ca5bcd08cc63da2f5caed08c87aa56bbb8e0f8330b2b9987b3ab3821f13631a35833ea18` |
| TLSH | `T1F0E13482BED6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsOLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvDg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_f62dd977
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3"
    family = "unknown"
    file_name = "f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:32:28"
  condition:
    hash.sha256(0, filesize) == "f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3"
}
```

### Sample 30: `c2acfd02193c82e4`

| Field | Value |
|---|---|
| SHA-256 | `c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e` |
| Family label | `unknown` |
| File name | `c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:31:00` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa0095786a76cd467320af1273e5073f` |
| SHA-1 | `87a6e81ad7982665caada06244d5d50ce9888136` |
| SHA-256 | `c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e` |
| SHA3-384 | `432e3ffe031d6940f74f053abf00cc21270639d72f48e4221e298503007077546ab52096045c41b9f4ba1c1621eeb4fa` |
| TLSH | `T1BA124047A2D0CE3FC8E957384467122472B394BEDF629713064915B63F423E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6AH5ML09V1J9G8YmH+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHLZMWT1YmehrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_c2acfd02
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e"
    family = "unknown"
    file_name = "c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:31:00"
  condition:
    hash.sha256(0, filesize) == "c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e"
}
```

### Sample 31: `92b0c47adb16044f`

| Field | Value |
|---|---|
| SHA-256 | `92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f` |
| Family label | `unknown` |
| File name | `92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:30:56` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ebb9e99acf7b37a14a954eb39d23d993` |
| SHA-1 | `4ed365c1090a48282a6b248cf7b43df3d27b1f39` |
| SHA-256 | `92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f` |
| SHA3-384 | `bee707328cd188147550d60f164cf939e37201b46b2e5d6bd6fab09d719a40e022a3c717c3f439548986908b81c495b1` |
| TLSH | `T157124047A2D0CE3FC8D95738446B122472B394BEDF629713064915B53F423E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6JH5ML09V1J9G8Ym8+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHuZMWT1YmdhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_92b0c47a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f"
    family = "unknown"
    file_name = "92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:30:56"
  condition:
    hash.sha256(0, filesize) == "92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f"
}
```

### Sample 32: `8e24fb6728108a7b`

| Field | Value |
|---|---|
| SHA-256 | `8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658` |
| Family label | `unknown` |
| File name | `8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:28:35` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `455c0a626e35d51de1c89e58e9ba3309` |
| SHA-1 | `cdd5b42d6defc0956f2cf5f9fe3f45c6e6c1c3ac` |
| SHA-256 | `8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658` |
| SHA3-384 | `69172e20818306267236dbf2ac9671c5e3980b5da379568b9330fdc5b3d29ccdb5a1ce25392d4d3285789982fa12c38f` |
| TLSH | `T1DC122F47A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6TH5ML09V1J9G8YmX+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH0ZMWT1YmOhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_8e24fb67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658"
    family = "unknown"
    file_name = "8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:28:35"
  condition:
    hash.sha256(0, filesize) == "8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658"
}
```

### Sample 33: `25268a4abad5d2aa`

| Field | Value |
|---|---|
| SHA-256 | `25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb` |
| Family label | `unknown` |
| File name | `25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:28:30` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12f028dc08587152abf7109d47bf9bc9` |
| SHA-1 | `1fd334a113ec1dce6b28644f6e23a1a1488c460b` |
| SHA-256 | `25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb` |
| SHA3-384 | `12b2949f049186bfe5567eff3e84249dbbc0e47e9b1788270e268e2d6eb07fc1e6906553e4b89138f7575a8fc1fc328f` |
| TLSH | `T1D4123047A2D0CE3FC8D9533844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6pH5ML09V1J9G8Ym0e+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHqZMWT1Ym+hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_25268a4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb"
    family = "unknown"
    file_name = "25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:28:30"
  condition:
    hash.sha256(0, filesize) == "25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb"
}
```

### Sample 34: `74dbacdd42ef1762`

| Field | Value |
|---|---|
| SHA-256 | `74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7` |
| Family label | `unknown` |
| File name | `74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:28:25` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4d9bb026c6804c25f4b727d4b8de9f8` |
| SHA-1 | `a65c6a3e97fb8114bc61a2f40e32b693112128e7` |
| SHA-256 | `74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7` |
| SHA3-384 | `e70bb1b0b48e5d88d688d4e223a6485ee9b66180c2d5d441ace38f0a426c7d3d88552da9136703c0190cf0d97ca5a216` |
| TLSH | `T108123047A2D0CE3FC8D9533844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `192:GqnWWHqZMWT1YmjbhrsnurfjTr8sbnsl:5WWg1Ymjb8Oe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_74dbacdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7"
    family = "unknown"
    file_name = "74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:28:25"
  condition:
    hash.sha256(0, filesize) == "74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7"
}
```

### Sample 35: `e969acb88c62a7bb`

| Field | Value |
|---|---|
| SHA-256 | `e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9` |
| Family label | `unknown` |
| File name | `e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:27:32` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2bdf215168a32133351d3659e1dc770` |
| SHA-1 | `480f3aeb2c33782e598ba88dd0f40e779ebd53ee` |
| SHA-256 | `e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9` |
| SHA3-384 | `d26be56920298e1502e170b5e4cd36988a6be702bb6b05f2a27f2009c3030508e410a8527f59cab635cd75c34b5acd07` |
| TLSH | `T1C9E14382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScseLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvzg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_e969acb8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9"
    family = "unknown"
    file_name = "e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:27:32"
  condition:
    hash.sha256(0, filesize) == "e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9"
}
```

### Sample 36: `ec3a5710ba3674c9`

| Field | Value |
|---|---|
| SHA-256 | `ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427` |
| Family label | `unknown` |
| File name | `ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:27:26` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a7d4d82efe0fd081053b5dc55aef955` |
| SHA-1 | `244cefe2d3817aa9472d8428ec6b4bd62d0156e4` |
| SHA-256 | `ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427` |
| SHA3-384 | `fed0086ff80fa1d11dd27174b9b9f8cf34b8c81b97acc70af43c4719751995473f0959e5652bbe0609a9fc0c39a46a09` |
| TLSH | `T178123047A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6VH5ML09V1J9G8Ymq+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHKZMWT1YmXhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_ec3a5710
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427"
    family = "unknown"
    file_name = "ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:27:26"
  condition:
    hash.sha256(0, filesize) == "ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427"
}
```

### Sample 37: `3470d490e1642124`

| Field | Value |
|---|---|
| SHA-256 | `3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715` |
| Family label | `unknown` |
| File name | `3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:25:58` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c4b50f536af50121c7061b8c5d27fa3` |
| SHA-1 | `ef8629dbc89cfd7c40448845fe01b2e17857fd01` |
| SHA-256 | `3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715` |
| SHA3-384 | `737d1fa64fdc91d4d47a197cc84a86737d09dbcffdb214aaf98874775e7e49c4c5ade48edbae05346c4abb54a3f59fa2` |
| TLSH | `T15FE14482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs6Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv/g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_3470d490
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715"
    family = "unknown"
    file_name = "3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:25:58"
  condition:
    hash.sha256(0, filesize) == "3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715"
}
```

### Sample 38: `698c7bbc14f9b3ec`

| Field | Value |
|---|---|
| SHA-256 | `698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a` |
| Family label | `unknown` |
| File name | `698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:25:53` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6cff3719078ccf89bcc58d444c5743f5` |
| SHA-1 | `8b3584cf9db7fe3ef54f6e1933eb2726b17fbb03` |
| SHA-256 | `698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a` |
| SHA3-384 | `9dd27e0b47ba1c4248bd91a69a0865c24d1baa5243aa38e166c6d97f6e567fb0e6037c999815b0df3e510689b8103b62` |
| TLSH | `T19A123047A2D0CE3FC8D953384467122472B794BEDF629723064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6hH5ML09V1J9G8Ym64+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH+ZMWT1YmyhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_698c7bbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a"
    family = "unknown"
    file_name = "698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:25:53"
  condition:
    hash.sha256(0, filesize) == "698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a"
}
```

### Sample 39: `a0c269bc19472b77`

| Field | Value |
|---|---|
| SHA-256 | `a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9` |
| Family label | `unknown` |
| File name | `a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:23:31` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6022455054dd917884e2fef8257520ab` |
| SHA-1 | `47a75ff0732654273a5bb3fc8777b052a8d563b7` |
| SHA-256 | `a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9` |
| SHA3-384 | `1ab0314a7290430818df902cc85848dd8d2a2eae2cbc3ace4baedace3b4ada29dfd29c00c82fca99ae1d1010c1d39300` |
| TLSH | `T136E14482BED6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs6Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv/g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_a0c269bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9"
    family = "unknown"
    file_name = "a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:23:31"
  condition:
    hash.sha256(0, filesize) == "a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9"
}
```

### Sample 40: `12a73188f2fbb620`

| Field | Value |
|---|---|
| SHA-256 | `12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382` |
| Family label | `unknown` |
| File name | `12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:23:25` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `271468188b1e99b0cd7abdb74d4f5338` |
| SHA-1 | `d8b11c7fa111d63e5a7e5ea6ade550482da1d264` |
| SHA-256 | `12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382` |
| SHA3-384 | `4571d74d90edde500641aec29e6f3863b31aa3b1f5e2c9767d29b856540f5bac36d6e87339ef02ccf3a5f88d4c578cee` |
| TLSH | `T1E2E14482BDD6CE3BCCA9627A1673C6203372C551AB439B07210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScscxLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvc8g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_12a73188
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382"
    family = "unknown"
    file_name = "12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:23:25"
  condition:
    hash.sha256(0, filesize) == "12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382"
}
```

### Sample 41: `0d30fe148aaefee8`

| Field | Value |
|---|---|
| SHA-256 | `0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114` |
| Family label | `Mirai` |
| File name | `0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:22:34` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a23a3923aa4ea8216af136d229c7b017` |
| SHA-1 | `3abaef2f575b75b4b6d22ca96bc0e2502d3d7380` |
| SHA-256 | `0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114` |
| SHA3-384 | `9917ad6f7b3141cae2a6ce0274f2a466e08adb1a6f15c0efe93eabec009dbaed45e52b77ab6f7842de9787763635d659` |
| TLSH | `T13BF13356BAEBCD73CCAD233907678714337588D2AB42AB13511C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtRWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7d4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_0d30fe14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114"
    family = "Mirai"
    file_name = "0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:22:34"
  condition:
    hash.sha256(0, filesize) == "0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114"
}
```

### Sample 42: `4f15bb6fceb386aa`

| Field | Value |
|---|---|
| SHA-256 | `4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4` |
| Family label | `unknown` |
| File name | `4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:22:29` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b917151d733e96821ff83be2ff4ac417` |
| SHA-1 | `e10124115976bb4291e5464e80fddfdbb3a6e6d6` |
| SHA-256 | `4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4` |
| SHA3-384 | `d92c9f327008d50d0f352666621aad1c42c3d1de02a412a6cbfbd9edcd7a91f65984c6f7c7aeb18eb50ee4f2999c9e2f` |
| TLSH | `T14F123047A2D0CE3FC8D9533844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6pH5ML09V1J9G8Ym1e+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHqZMWT1YmBhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_4f15bb6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4"
    family = "unknown"
    file_name = "4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:22:29"
  condition:
    hash.sha256(0, filesize) == "4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4"
}
```

### Sample 43: `abdb1c9eb36573ef`

| Field | Value |
|---|---|
| SHA-256 | `abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95` |
| Family label | `unknown` |
| File name | `abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:21:14` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e08b1fc3dbb5d703fde7d183d6a21036` |
| SHA-1 | `35d9aa35d7d55358627f8ac6cc03c80a61e576a0` |
| SHA-256 | `abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95` |
| SHA3-384 | `3097784e2bee0c6b3862646b5821738b6bb4449f5a92aa5462e7e4712d8a96ec8fe6f61df0a006437f8d271b40717ff4` |
| TLSH | `T1C1123047A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6JH5ML09V1J9G8YmX+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHuZMWT1YmOhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_abdb1c9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95"
    family = "unknown"
    file_name = "abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:14"
  condition:
    hash.sha256(0, filesize) == "abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95"
}
```

### Sample 44: `8d45ff2145bf1cf4`

| Field | Value |
|---|---|
| SHA-256 | `8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00` |
| Family label | `unknown` |
| File name | `8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:21:10` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd9cc25054c204beb810f9e491a95c3a` |
| SHA-1 | `e2f6b8bc514862c60428eefeb6eb4f04d2ae43f6` |
| SHA-256 | `8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00` |
| SHA3-384 | `0c5e374a153ee9cb51fc2b8635ed3c017debca388b937ff3f79b822b6b2094337076484cf8306dbfbd8701b450064bc2` |
| TLSH | `T1FEE14482BDD6CE3BCCA9627A1673C6203372C551AB439B07210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsDLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvmg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_8d45ff21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00"
    family = "unknown"
    file_name = "8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:10"
  condition:
    hash.sha256(0, filesize) == "8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00"
}
```

### Sample 45: `11a1b08d82af8a28`

| Field | Value |
|---|---|
| SHA-256 | `11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769` |
| Family label | `unknown` |
| File name | `11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:21:04` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f7dadd73d4e4288d4516c4af4997fc6` |
| SHA-1 | `f69208dbc434515236cd96f8b1fdd7d79dd91b7c` |
| SHA-256 | `11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769` |
| SHA3-384 | `3940c4c1ec000b0482f8c5cb3618ff6c00610d14ff597b66736227fa9295b322c32b9f2274082c17b2ddc42b79a63130` |
| TLSH | `T191E13382B9D6CE3BCCE9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsmLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv7g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_11a1b08d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769"
    family = "unknown"
    file_name = "11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:04"
  condition:
    hash.sha256(0, filesize) == "11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769"
}
```

### Sample 46: `271cba68657a9f19`

| Field | Value |
|---|---|
| SHA-256 | `271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8` |
| Family label | `unknown` |
| File name | `271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:21:00` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c91d837d69398d289d756de7bdf07669` |
| SHA-1 | `030d9b10e1fca74328853df5693a86a411559504` |
| SHA-256 | `271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8` |
| SHA3-384 | `81d92004aae9dcc62bcb648ef53486ce8b76ebd39314b3980c8affa2b21e33ae5e5b8e7747bb0fc5290a431662ae6ebb` |
| TLSH | `T162123047A2D0CE3FC8D9573844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6cH5ML09V1J9G8YmZ+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHrZMWT1YmkhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_271cba68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8"
    family = "unknown"
    file_name = "271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:00"
  condition:
    hash.sha256(0, filesize) == "271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8"
}
```

### Sample 47: `2a86691e5c8b2dc6`

| Field | Value |
|---|---|
| SHA-256 | `2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0` |
| Family label | `Mirai` |
| File name | `2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:20:55` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b119cd96bf09f764e374f9b7b2df8fc` |
| SHA-1 | `a6d73475f1deb06188647debe2095e4ed1f860e9` |
| SHA-256 | `2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0` |
| SHA3-384 | `db1e942a0c2584ff4f4bd3a221db898cceb496e8ea1f0f6e8a54b3cb158abc3593f768e7a8411ec8149297bd2fc6391d` |
| TLSH | `T117125147A2D1CE7FC8E813384467122472BBD47ADFA29713050C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5/PlTTej6TNJ9VMNNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTN9TTfTpVGdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_2a86691e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0"
    family = "Mirai"
    file_name = "2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:20:55"
  condition:
    hash.sha256(0, filesize) == "2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0"
}
```

### Sample 48: `dad7b1af7d785051`

| Field | Value |
|---|---|
| SHA-256 | `dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0` |
| Family label | `unknown` |
| File name | `dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0.exe` |
| File type | `exe` |
| First seen | `2026-12-18 02:17:37` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3583a6c5c365d043aa184ee20196242` |
| SHA-1 | `97df596cc194bf494208d135c8e7152adfc9e6ff` |
| SHA-256 | `dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0` |
| SHA3-384 | `e54ae4841ea23d204f6f062a0e70606451d01226f4c480e39ebb7e15100cf3a71d29c59d5a192345e499f73f13da44f6` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C825AE1E595F4C31C83E657E62D8CCC59BDDABE27A05E207DA7108EECF850B49A6301B` |
| SSDEEP | `24576:geIWYW4BgLT5PAm5HBQKn03AlHHZOQzamwk:JhSBSuGQ20KHcQzfwk` |
| ICON-DHASH | `982d184449c56592` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_dad7b1af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0"
    family = "unknown"
    file_name = "dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0.exe"
    file_type = "exe"
    first_seen = "2026-12-18 02:17:37"
  condition:
    hash.sha256(0, filesize) == "dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0"
}
```

### Sample 49: `89b68c5516cc9b48`

| Field | Value |
|---|---|
| SHA-256 | `89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd` |
| Family label | `Mirai` |
| File name | `89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:17:29` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d6273fca8faa57bf0fc9ab6965b8086` |
| SHA-1 | `0f22e8c963c0fd682a83735c207012981e336d79` |
| SHA-256 | `89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd` |
| SHA3-384 | `63a3d3d618fbfa587f259363848e4b035b9e73ea5c122d50e73693b696f19d2cebb1bc9016c3e843bcf8e82516eaa532` |
| TLSH | `T133125147A2D1CE7FC8E813384457122472BBD47ADFA29713060C65B66E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5FlTTej6TNJ9VrNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WT1TTfTpVvdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_89b68c55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd"
    family = "Mirai"
    file_name = "89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:17:29"
  condition:
    hash.sha256(0, filesize) == "89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd"
}
```

### Sample 50: `0d18fbdd41703ae6`

| Field | Value |
|---|---|
| SHA-256 | `0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780` |
| Family label | `unknown` |
| File name | `0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:17:25` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a11ee8664eb09a47bdeb7f27dbec47a` |
| SHA-1 | `7a2de9a282fa466da67b23a91ab982c80796baee` |
| SHA-256 | `0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780` |
| SHA3-384 | `c6258a4fa9fa8ebe65d7a32c33572715f244fca00a3b077ad451df9f0f6aabd0956ad46daa85ce97cfa0e20032b0dd7c` |
| TLSH | `T166123F47A2D0CE3FC8D9573844A7122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6VH5ML09V1J9G8Yma+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHKZMWT1YmnhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_0d18fbdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780"
    family = "unknown"
    file_name = "0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:17:25"
  condition:
    hash.sha256(0, filesize) == "0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780"
}
```

### Sample 51: `9126ee1c709fd7eb`

| Field | Value |
|---|---|
| SHA-256 | `9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75` |
| Family label | `unknown` |
| File name | `9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:15:49` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e5193c80245f3554e23d313f0a00265` |
| SHA-1 | `67d71d7ed1a9d80113b118a828bdafda65caf779` |
| SHA-256 | `9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75` |
| SHA3-384 | `9a380cc392c5d2d9915fccbc44b3db4e57b9d9714b9b2171a425cbb90e1fc310cf54f8cc9ba2932b3041038d9b340fcd` |
| TLSH | `T19D22EC17F3E5DDFFC8AA577409A713703223C836DB428783680C46547FAB29E6EA5644` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOEtsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxEtsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_9126ee1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75"
    family = "unknown"
    file_name = "9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:15:49"
  condition:
    hash.sha256(0, filesize) == "9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75"
}
```

### Sample 52: `a4df094b1fc7ed48`

| Field | Value |
|---|---|
| SHA-256 | `a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d` |
| Family label | `unknown` |
| File name | `a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:10:59` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d1c708fab62c35e183bbc69c8c4b8df` |
| SHA-1 | `d04305b3ebfb364f8ce2fec325b5e12d300d040a` |
| SHA-256 | `a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d` |
| SHA3-384 | `ea41e1d3f7a4edde4aea4f59830abac6c50750ea08af82ce5423614e391fb2057246d26bfe61f60a68337d0a50596947` |
| TLSH | `T1EFE13482B9D6CE3BCCE962761673C6203372C951AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs1Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvAg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_a4df094b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d"
    family = "unknown"
    file_name = "a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:10:59"
  condition:
    hash.sha256(0, filesize) == "a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d"
}
```

### Sample 53: `6e772faff7137429`

| Field | Value |
|---|---|
| SHA-256 | `6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76` |
| Family label | `unknown` |
| File name | `6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:10:54` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f74cb15a0a50a8d3b3a49a2817e2d204` |
| SHA-1 | `fd1a8a58da3e787b3a8b83ed5bff2c58cfd48e89` |
| SHA-256 | `6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76` |
| SHA3-384 | `4732ccc369b31be30bfc8416ef9ea8b63d4c658ba502c47dcfa968aa795c7922764272c8c7f4f0fef4e6c9fbc0f760fa` |
| TLSH | `T1BAE17117E2E2CD32D8D4137E45930A1A227DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3QJheuhi115Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbgJhA5Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_6e772faf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76"
    family = "unknown"
    file_name = "6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:10:54"
  condition:
    hash.sha256(0, filesize) == "6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76"
}
```

### Sample 54: `735c203800be6e05`

| Field | Value |
|---|---|
| SHA-256 | `735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a` |
| Family label | `unknown` |
| File name | `735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:10:50` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2ecd0dc453f32b54951173217d4bfac2` |
| SHA-1 | `8754885dd0ec16546b45a0240722a12fac257b6c` |
| SHA-256 | `735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a` |
| SHA3-384 | `0b9528fe3d1a1a963ca6b4dd0feecb190ec27a34226a22290f10d0d263269d0efa330ada61dd808c44c02df6e270ea0e` |
| TLSH | `T152123047A2D0CE3FC8D953384467122472B794BEDF629713064915B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Yma+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmnhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_735c2038
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a"
    family = "unknown"
    file_name = "735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:10:50"
  condition:
    hash.sha256(0, filesize) == "735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a"
}
```

### Sample 55: `f2d0305a7dbe56dc`

| Field | Value |
|---|---|
| SHA-256 | `f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f` |
| Family label | `unknown` |
| File name | `f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:08:21` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fb9db8ca3fefb378c6790112af664cf6` |
| SHA-1 | `863c644bcb9aedd62c51b59be88c2bfaf6d64ef1` |
| SHA-256 | `f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f` |
| SHA3-384 | `0cb96cdd07ac4198c1f1a0eef4116af09def4ca5495d21df79e2954222e93bdba728b8dbda395c73b1d8f4619d4758d4` |
| TLSH | `T114123047A2D0CE3FC8D953384467122472B794BEDF629713064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ymg+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1Ym5hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_f2d0305a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f"
    family = "unknown"
    file_name = "f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:08:21"
  condition:
    hash.sha256(0, filesize) == "f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f"
}
```

### Sample 56: `d915bf3b2ef9e47f`

| Field | Value |
|---|---|
| SHA-256 | `d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac` |
| Family label | `unknown` |
| File name | `d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:07:21` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aac43e47849816d0dca19eb0f819d179` |
| SHA-1 | `3b986783a22dde3bc769a738afa9894eecabe92d` |
| SHA-256 | `d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac` |
| SHA3-384 | `9830022d3e6d07b1d0ede2ba91393492d201250e9cb749040303334a5d25869986a7109e13a63354cb0855d98d5279b8` |
| TLSH | `T16CE13282BDD6CE3BCCA9627A167386203372C951AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs0Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvhg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_d915bf3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac"
    family = "unknown"
    file_name = "d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:07:21"
  condition:
    hash.sha256(0, filesize) == "d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac"
}
```

### Sample 57: `bf1fa16e61b4e8c1`

| Field | Value |
|---|---|
| SHA-256 | `bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47` |
| Family label | `unknown` |
| File name | `bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:07:17` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34c87598bc441fad63265b71123fc060` |
| SHA-1 | `c958baa160e6ace4b61d127ab3b9833eafb14881` |
| SHA-256 | `bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47` |
| SHA3-384 | `804abac104560723116dacf8b18b9e58f9d2eef04863942318144adbf898d1478b51ee75b0422cc28144259e16c4ce32` |
| TLSH | `T19BE17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3pJheuhi05Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbZJhAaZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_bf1fa16e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47"
    family = "unknown"
    file_name = "bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:07:17"
  condition:
    hash.sha256(0, filesize) == "bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47"
}
```

### Sample 58: `f0b2ff29f5f7172c`

| Field | Value |
|---|---|
| SHA-256 | `f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f` |
| Family label | `unknown` |
| File name | `f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:05:55` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36f2c73ef4723bbeb87851a11e1a45fe` |
| SHA-1 | `435e542d3f4d1a218bb8b08cb4bb1d67c03b1f0a` |
| SHA-256 | `f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f` |
| SHA3-384 | `9b2d483ab43e922d0ad1e403a13254836c3c2e8859f1a37389ad154b1821f28abf08ed62490297e67b3a94e6758504f7` |
| TLSH | `T190123F47A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6VH5ML09V1J9G8Ymd+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHKZMWT1YmQhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_f0b2ff29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f"
    family = "unknown"
    file_name = "f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:05:55"
  condition:
    hash.sha256(0, filesize) == "f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f"
}
```

### Sample 59: `5dda85b54ee4258f`

| Field | Value |
|---|---|
| SHA-256 | `5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a` |
| Family label | `unknown` |
| File name | `5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:05:51` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7658286c6297bf1d20a41b07dcd62792` |
| SHA-1 | `4b0e0c315fcb80340c666cf06eafb785a98859bd` |
| SHA-256 | `5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a` |
| SHA3-384 | `1723554f92a2d76f8ab5dce697736918ef6965625b7f87c5af2a2cc9fe4c6a7026ebd86fc0049a7cb4d4a79298c7a8f6` |
| TLSH | `T149E14482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsYLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvlg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_5dda85b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a"
    family = "unknown"
    file_name = "5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:05:51"
  condition:
    hash.sha256(0, filesize) == "5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a"
}
```

### Sample 60: `2b3da2d173a51a20`

| Field | Value |
|---|---|
| SHA-256 | `2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b` |
| Family label | `unknown` |
| File name | `2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b.elf` |
| File type | `elf` |
| First seen | `2026-12-18 02:02:15` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ded0630d4cf6966cdc8a7d2f138ef363` |
| SHA-1 | `74b507599d4613f5bcb88e5f4d1559588ff83374` |
| SHA-256 | `2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b` |
| SHA3-384 | `ea03885b02208862281922962e825e7646cde0083ab47a19cfea64e5fb93880926855e474f47e7783f4ab69d883c7d92` |
| TLSH | `T10AE17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3IJheuhiE5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb4JhAqZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_2b3da2d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b"
    family = "unknown"
    file_name = "2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:02:15"
  condition:
    hash.sha256(0, filesize) == "2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b"
}
```

### Sample 61: `e16876cddfc3fd2d`

| Field | Value |
|---|---|
| SHA-256 | `e16876cddfc3fd2d45492f81ebcfce41971b3a34e69518c9d68015a5ddb45179` |
| Family label | `unknown` |
| File name | `vqwlksdne.sh` |
| File type | `sh` |
| First seen | `2026-12-18 02:00:07` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `521942c95e1bbea038a200ba4a133547` |
| SHA-1 | `1f0ac164f6a85b5e0661b6d8cef113a8ff28fb16` |
| SHA-256 | `e16876cddfc3fd2d45492f81ebcfce41971b3a34e69518c9d68015a5ddb45179` |
| SHA3-384 | `1190b29de0cae99b164c050e6fa0d890d4712db374e04ae3c5961cccf6c61e0d135d713829cbc32118bf897b9e20f151` |
| TLSH | `T1A341B4D61310C4110541BF1C69F58E3BF319AAE9E8E3C508A8F7093B5904B4B69BCFEA` |
| SSDEEP | `48:+029tu0yeWy0yqC0dcT0fuLyQ0aZA0mNk0X2d0sber0UzC0D6tk:+029tu0yFy0yqC0dcT0fux0aZA0mNk0v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_e16876cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e16876cddfc3fd2d45492f81ebcfce41971b3a34e69518c9d68015a5ddb45179"
    family = "unknown"
    file_name = "vqwlksdne.sh"
    file_type = "sh"
    first_seen = "2026-12-18 02:00:07"
  condition:
    hash.sha256(0, filesize) == "e16876cddfc3fd2d45492f81ebcfce41971b3a34e69518c9d68015a5ddb45179"
}
```

### Sample 62: `efaa6b39b0d705ba`

| Field | Value |
|---|---|
| SHA-256 | `efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a` |
| Family label | `Mirai` |
| File name | `t8` |
| File type | `elf` |
| First seen | `2026-12-18 02:00:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dbb0509baf66d32ee6c460581ce7bbba` |
| SHA-1 | `e7991662c621545ba053b53a77fc4dd2240b7fda` |
| SHA-256 | `efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a` |
| SHA3-384 | `763d42657f02f4d9a0fcf0c451e6344bbb02eb7c00be3f5211ed8f9ae704565525e16266ed85c2f8215c11356ab3d242` |
| TLSH | `T192E43B06EF845FEBC46FCD70492EC34711DDE8C792C5A62A71FC4A8CBA5D25A0AD3498` |
| SSDEEP | `12288:G200sPGX9L5RkSeFNwSiqKa8Ykj1yVfiD7aPd9ON0xyhVCATcIaQGFBZFArRFJ/M:fJ5SySiztYBfwGFKYf0AooT/T` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_efaa6b39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a"
    family = "Mirai"
    file_name = "t8"
    file_type = "elf"
    first_seen = "2026-12-18 02:00:04"
  condition:
    hash.sha256(0, filesize) == "efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a"
}
```

### Sample 63: `1445c326568bd447`

| Field | Value |
|---|---|
| SHA-256 | `1445c326568bd447c333f6917ead9aa31862a0bc95c1a859437b04e657af2a23` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:57:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0df589914d64c31d9e7c0dd256c80a7` |
| SHA-1 | `b36f397ddec0522afe7a4fb591b57dcadfd1a10e` |
| SHA-256 | `1445c326568bd447c333f6917ead9aa31862a0bc95c1a859437b04e657af2a23` |
| SHA3-384 | `aae8b4b613e7fb69b96c5723360f993729a6545c5af09c8dcd8a794a61e71257e69e8e93099bb88c0eff975e8b3f199b` |
| TLSH | `T1EB556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSu:SDjxB4m5n8XlaPWi+d+a4TjxQP4w` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_063_1445c326
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1445c326568bd447c333f6917ead9aa31862a0bc95c1a859437b04e657af2a23"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:57:07"
  condition:
    hash.sha256(0, filesize) == "1445c326568bd447c333f6917ead9aa31862a0bc95c1a859437b04e657af2a23"
}
```

### Sample 64: `2330280069fc5ea4`

| Field | Value |
|---|---|
| SHA-256 | `2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-18 01:57:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3da1b3bcecb6e5f3288e82573b0b7d0a` |
| SHA-1 | `f22d6e1263bc26c7fd9759c25dbdb14dd5d74e08` |
| SHA-256 | `2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55` |
| SHA3-384 | `34e3d86d756558e0450ba2874ea2ebe12746b841a83b9a327e0ebf7d904f4419221ddb9d308b77946c21905c5702115a` |
| TLSH | `T183256B6373318F58E361D63405F38B259AA612A30BF251C6A37CC6207A5176D6C9FFE8` |
| TELFHASH | `t159f02e9d097c2e19575379742edc90b2a8078476df2f0f1289258715311d0d599494bb` |
| SSDEEP | `24576:9WG9BgadMbJrmM85YJ22WXXkAp4McGF/fqYEYdEmV4VWi4vmHtDH6:cGTgadMbJrmM8V2CXB4MX/XOmVDi4vm4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_23302800
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-18 01:57:04"
  condition:
    hash.sha256(0, filesize) == "2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55"
}
```

### Sample 65: `68ebbd139eaf7c2f`

| Field | Value |
|---|---|
| SHA-256 | `68ebbd139eaf7c2fe3f1067320b284634da0589c5632389e2299174545bf7af4` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:55:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `584fa9ec1fa75dfaebd773a7d1ef684d` |
| SHA-1 | `083231ad8aa98e1cb84726acbe04ef4318939db4` |
| SHA-256 | `68ebbd139eaf7c2fe3f1067320b284634da0589c5632389e2299174545bf7af4` |
| SHA3-384 | `4ac38acbb653fe3af87019f36145824a7409b0f934c6b12e40a92afc2cb93f318a712462ae389e6d3850a3bb9bb46285` |
| TLSH | `T162556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSd:SDjxB4m5n8XlaPWi+d+a4TjxQP4H` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_065_68ebbd13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68ebbd139eaf7c2fe3f1067320b284634da0589c5632389e2299174545bf7af4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:55:05"
  condition:
    hash.sha256(0, filesize) == "68ebbd139eaf7c2fe3f1067320b284634da0589c5632389e2299174545bf7af4"
}
```

### Sample 66: `26da36ce357e43c3`

| Field | Value |
|---|---|
| SHA-256 | `26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8` |
| Family label | `Mirai` |
| File name | `zaturax86` |
| File type | `elf` |
| First seen | `2026-12-18 01:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `048b3714a159e09fa05c04f6994274eb` |
| SHA-1 | `8a005968759504dcb10aa57bb792a5aad73c2b75` |
| SHA-256 | `26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8` |
| SHA3-384 | `46ddb9a98ca6384c29f62574355676b943dc8bd1e6f519c892e371778514dfdabfdd4e037d4844e9ca3af4350ac20a5e` |
| TLSH | `T1F6533BC8E64BD9F8EC1502B4103BF73A5776F53A105CEEA7D7A49A33A852E41D20729C` |
| TELFHASH | `t1bf2100f94abf6cf9b7e46480d10e5a61296bc53b144036a64633dd3022afd82407dc3c` |
| SSDEEP | `1536:0mWpQDwVGuGO3ipr1j1woVpvBE77vHx4O4EIYP+:0uwV1G4iphjWoVwfgEl2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_26da36ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8"
    family = "Mirai"
    file_name = "zaturax86"
    file_type = "elf"
    first_seen = "2026-12-18 01:54:04"
  condition:
    hash.sha256(0, filesize) == "26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8"
}
```

### Sample 67: `85fc52322a9e0c8a`

| Field | Value |
|---|---|
| SHA-256 | `85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b` |
| Family label | `Mirai` |
| File name | `85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b` |
| File type | `elf` |
| First seen | `2026-12-18 01:53:12` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6b47a0f0c58b729cb5fdb41449f83e1` |
| SHA-1 | `370bae52a56bf9cc6c9ed34babcaabb9b2c638ef` |
| SHA-256 | `85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b` |
| SHA3-384 | `13d6667ecbe2791170f16d919ea6132bafbece8e1c1c4f21b451e25fa23bb73f30942f34ab6e6990fbb2e3b2a6ca36fe` |
| TLSH | `T1C9114EAA63A25E2BCC5502779C9F5750F372AE44868EF513F31117150C7E71A1A31587` |
| SSDEEP | `24:JColMlgP9qD0at6dFSy4WzLCkIddx2HuGID1Nf8:JColMOFqDPtmFSy4WzLmGIRNE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_85fc5232
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b"
    family = "Mirai"
    file_name = "85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b"
    file_type = "elf"
    first_seen = "2026-12-18 01:53:12"
  condition:
    hash.sha256(0, filesize) == "85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b"
}
```

### Sample 68: `cd45b059da6de652`

| Field | Value |
|---|---|
| SHA-256 | `cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2` |
| Family label | `unknown` |
| File name | `cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2` |
| File type | `gz` |
| First seen | `2026-12-18 01:48:31` |
| Reporter | `chka` |
| Tags | `archive, gz, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42470cc13a682eddb6006f36b2dcc7cd` |
| SHA-1 | `f8607c46e5aca76af308f3d5e56f24457557ed57` |
| SHA-256 | `cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2` |
| SHA3-384 | `35e072fce21e61f8ce4aa39c6d2e3c8130e3794b14855da29fca972bf59369dde76643b1f075eb6834876c484dc8db53` |
| TLSH | `T198063353593FCDAC0F88116389D545C8567332F828A404B23C6AAB259B4B74BF7FF4A2` |
| SSDEEP | `98304:S/uWIK0xpivSVlWtOLte6eQqlkj4z4EkyfCK3:S/TIK0tuQqs4UEkyf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_cd45b059
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2"
    family = "unknown"
    file_name = "cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2"
    file_type = "gz"
    first_seen = "2026-12-18 01:48:31"
  condition:
    hash.sha256(0, filesize) == "cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2"
}
```

### Sample 69: `5955fdd9fdd4c8db`

| Field | Value |
|---|---|
| SHA-256 | `5955fdd9fdd4c8db536b8a62a641325e23d2dc47868283fe39990dbb5a145470` |
| Family label | `Mirai` |
| File name | `zaturaarm7` |
| File type | `elf` |
| First seen | `2026-12-18 01:48:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a30d261aa075f28a1df858819be32778` |
| SHA-1 | `5c2f3332aea108763f342e7957a7dbc3e2028691` |
| SHA-256 | `5955fdd9fdd4c8db536b8a62a641325e23d2dc47868283fe39990dbb5a145470` |
| SHA3-384 | `e1f8a1b258d5db30ed4b948ad5110d220abf6d735d7c4ac5c5d9be42263ea3ab7d85f4c19ee5962897d79945c70ca345` |
| TLSH | `T114E33C56EA418A13C4D51779BAAF42493323A764D3DB33069D289FB43F8776E4E33902` |
| TELFHASH | `t1f821edb2532a91245659cfdc9ed873aa022ec2261387df33fe11c0bc901609eb531c4f` |
| SSDEEP | `3072:DGiz4Q7QgMByDAzZtE0ZPfZRen5MPV+EnYWKvzwM/9sabg6nJC:D3z4Q71b8ZtEqPBRen5MPsEDKvMM/9sb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_5955fdd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5955fdd9fdd4c8db536b8a62a641325e23d2dc47868283fe39990dbb5a145470"
    family = "Mirai"
    file_name = "zaturaarm7"
    file_type = "elf"
    first_seen = "2026-12-18 01:48:04"
  condition:
    hash.sha256(0, filesize) == "5955fdd9fdd4c8db536b8a62a641325e23d2dc47868283fe39990dbb5a145470"
}
```

### Sample 70: `6d49874710ef4cbe`

| Field | Value |
|---|---|
| SHA-256 | `6d49874710ef4cbed5cce22c2e74887d786f02a2feeebe58eb48373ea123a96f` |
| Family label | `Mirai` |
| File name | `arm64` |
| File type | `elf` |
| First seen | `2026-12-18 01:47:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1ae5c8e788bec17e4fb3b6f34ae004f` |
| SHA-1 | `b8cccf83e443da2192074c5c0a279a946d351b4b` |
| SHA-256 | `6d49874710ef4cbed5cce22c2e74887d786f02a2feeebe58eb48373ea123a96f` |
| SHA3-384 | `24e98b3695031a95fc1e8944d0573f87360a54c69e6f5a3e3601a6392a835f41691cf0a1ad9e3e4dfc2caa27efcf6a58` |
| TLSH | `T16615AF44DC1DD422EEC9F0BD5CD40F80734739E91265C39A6822515EEFC2AE86BFAB52` |
| SSDEEP | `24576:jmeM5Z9Hy+5dmmU/4+aCrywORFwjI2gq:SF5JtxxRBq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_6d498747
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d49874710ef4cbed5cce22c2e74887d786f02a2feeebe58eb48373ea123a96f"
    family = "Mirai"
    file_name = "arm64"
    file_type = "elf"
    first_seen = "2026-12-18 01:47:06"
  condition:
    hash.sha256(0, filesize) == "6d49874710ef4cbed5cce22c2e74887d786f02a2feeebe58eb48373ea123a96f"
}
```

### Sample 71: `bb24026432f80e8e`

| Field | Value |
|---|---|
| SHA-256 | `bb24026432f80e8e4656536ba9501a89942c96f78257d2001419cd91c47dfece` |
| Family label | `Mirai` |
| File name | `t7` |
| File type | `elf` |
| First seen | `2026-12-18 01:47:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b20c636458466a7c7a7bee70553c5945` |
| SHA-1 | `0c403336fd20993b9c438fe3a3451531fb42dd7a` |
| SHA-256 | `bb24026432f80e8e4656536ba9501a89942c96f78257d2001419cd91c47dfece` |
| SHA3-384 | `e177aa83b56cefe076a0e3480be0b867a0f9bb2cc12817393620ed153eb24c784f260aa5a727f7e60e17b4c04ed94850` |
| TLSH | `T1EEE46B23B711DFA5E315E67009F3C6955AE520B20AE240D572BCC71C7E21A2E2D5FEE8` |
| TELFHASH | `t1e941ac18097813f0a3645c9d56edff36e6a330df3e162d378e10e85aab69a835d10c1c` |
| SSDEEP | `12288:/+GMfCmBFIdSa+G4D9GA5qM1NZQUU8WgprVr3N1HFC:Wjfxh64D9GAIuNZTT5jNa` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_bb240264
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb24026432f80e8e4656536ba9501a89942c96f78257d2001419cd91c47dfece"
    family = "Mirai"
    file_name = "t7"
    file_type = "elf"
    first_seen = "2026-12-18 01:47:04"
  condition:
    hash.sha256(0, filesize) == "bb24026432f80e8e4656536ba9501a89942c96f78257d2001419cd91c47dfece"
}
```

### Sample 72: `4070a2ec18a8b5fd`

| Field | Value |
|---|---|
| SHA-256 | `4070a2ec18a8b5fda3c015945c1bbf2528580d8f7362a1eb5659a3ae9a3321bb` |
| Family label | `Mirai` |
| File name | `zaturaarm` |
| File type | `elf` |
| First seen | `2026-12-18 01:44:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7562f8b0b8e7ae33c1d6bcaf2f7bf513` |
| SHA-1 | `22d2a23e395515a1207de68d94910a4320196b44` |
| SHA-256 | `4070a2ec18a8b5fda3c015945c1bbf2528580d8f7362a1eb5659a3ae9a3321bb` |
| SHA3-384 | `cb65408aedade258ad84dd16382b163f788f5526d4cec10dbc84878abfa7438b22397288f9b354010ff75d4f2e796d7d` |
| TLSH | `T188632B91BC929A12C6E423B6FA2E41CC332663A8D2EF3217DD115F1537CA92F0E77651` |
| TELFHASH | `t10901f4c2de000dff37e5d86061cda11a2949bb536d0128c3a4de5e5f6767585f101415` |
| SSDEEP | `768:TxNYmIKMWUwRD84rJBQ6diQmzxISxN6gGNEBlOZLhwmpxjRNeGMVQnaYvq/mNEoe:dNYnKjLrOxNQEHsLPjRHaQCmNJ6T1NX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_4070a2ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4070a2ec18a8b5fda3c015945c1bbf2528580d8f7362a1eb5659a3ae9a3321bb"
    family = "Mirai"
    file_name = "zaturaarm"
    file_type = "elf"
    first_seen = "2026-12-18 01:44:03"
  condition:
    hash.sha256(0, filesize) == "4070a2ec18a8b5fda3c015945c1bbf2528580d8f7362a1eb5659a3ae9a3321bb"
}
```

### Sample 73: `5d293dde6e9cfdb7`

| Field | Value |
|---|---|
| SHA-256 | `5d293dde6e9cfdb7182caf372c8c81d30d549849b289f6d131073141c7ed5b08` |
| Family label | `Mirai` |
| File name | `s390x` |
| File type | `elf` |
| First seen | `2026-12-18 01:42:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `128ad57885f993d7d9148e874ae22124` |
| SHA-1 | `2d1c6c4aaf3500701113cdd71c9fbe58eb6b8183` |
| SHA-256 | `5d293dde6e9cfdb7182caf372c8c81d30d549849b289f6d131073141c7ed5b08` |
| SHA3-384 | `e8b0727d0124f8ea4775f4995afa5abfb138510132d179439f8e36fb04eaae4292b520f9b613561b587a5670565d8295` |
| TLSH | `T1F1441CCEB528D2DAC8601D33C539B2F783DA323646955A1C5EDDDB2A48F76070726E32` |
| SSDEEP | `6144:409Szmvd8ETpxmP0gDNumU6BiUG365FaE:40EzmvdN9bgD7UQG654` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_5d293dde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d293dde6e9cfdb7182caf372c8c81d30d549849b289f6d131073141c7ed5b08"
    family = "Mirai"
    file_name = "s390x"
    file_type = "elf"
    first_seen = "2026-12-18 01:42:07"
  condition:
    hash.sha256(0, filesize) == "5d293dde6e9cfdb7182caf372c8c81d30d549849b289f6d131073141c7ed5b08"
}
```

### Sample 74: `ee14222d0ecfbf5a`

| Field | Value |
|---|---|
| SHA-256 | `ee14222d0ecfbf5a6c321aa345ddd091a83ea4d402044c04b57c10736ca9d4c2` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-18 01:42:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ef04664bba1fbb0105bb38c60ed180d4` |
| SHA-1 | `b06591b7dd50d55da81f555b1f6ae91c5975848b` |
| SHA-256 | `ee14222d0ecfbf5a6c321aa345ddd091a83ea4d402044c04b57c10736ca9d4c2` |
| SHA3-384 | `20b736eb03ddea508e03ceeeea96010f347f5093dcf3126107daabc9d9f7fb803bfd869ac17a52cbaf08bfee21ed4f79` |
| TLSH | `T173245B03EAD290FDD18BD074CB9F922BEA3174951130BA5F6BD86E322E35F61522D391` |
| TELFHASH | `t19081bb7009a2286873e7d551b352f67dad36086098dd72f8aa53fdf4edd9bc24c82831` |
| SSDEEP | `6144:Ls2RRJJElJAy3izZ1MmfQHfsGgpBNsX9U9:w2PbSACizZS/sGp9U9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_ee14222d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee14222d0ecfbf5a6c321aa345ddd091a83ea4d402044c04b57c10736ca9d4c2"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-18 01:42:04"
  condition:
    hash.sha256(0, filesize) == "ee14222d0ecfbf5a6c321aa345ddd091a83ea4d402044c04b57c10736ca9d4c2"
}
```

### Sample 75: `f7ef18e666f8d185`

| Field | Value |
|---|---|
| SHA-256 | `f7ef18e666f8d18585854b2bf5643bca886f20d0e4f4f2b630f4339e6db64e44` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:41:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ea5840e69d58e00097f35957e315759` |
| SHA-1 | `3fa1883d9a95b9a0faef69ccde02c24e829b9fe8` |
| SHA-256 | `f7ef18e666f8d18585854b2bf5643bca886f20d0e4f4f2b630f4339e6db64e44` |
| SHA3-384 | `ecf794503107f20f7fe6b4a1d62c3cf67daa1e5f391097b3ef198be8c1406be2358c59897b25bd98228a47734a9c6471` |
| TLSH | `T1D0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS6:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_075_f7ef18e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7ef18e666f8d18585854b2bf5643bca886f20d0e4f4f2b630f4339e6db64e44"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:41:04"
  condition:
    hash.sha256(0, filesize) == "f7ef18e666f8d18585854b2bf5643bca886f20d0e4f4f2b630f4339e6db64e44"
}
```

### Sample 76: `643b8011d3b45e05`

| Field | Value |
|---|---|
| SHA-256 | `643b8011d3b45e05b8f2ce94e096aa3a2739b122d1080ace0d0285061b7affe6` |
| Family label | `Mirai` |
| File name | `zaturaspc` |
| File type | `elf` |
| First seen | `2026-12-18 01:38:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `028fd1badd069ff56dcb33257524d4fd` |
| SHA-1 | `d583092a808bb5cd93b1a6ff01b116e6527a4b50` |
| SHA-256 | `643b8011d3b45e05b8f2ce94e096aa3a2739b122d1080ace0d0285061b7affe6` |
| SHA3-384 | `4a99e89767966c129b4f7e0ac75b83f034a014c11da3f706293e15943c8b8c4adc148e9ddaa244fb0512d72b1fcded6c` |
| TLSH | `T1B8636B36BA392A27C0D0B47A12F74764F2F1474E25ACCA1E7D730E4EEF216506947AB4` |
| SSDEEP | `1536:BqWgcrvS3A0nKmJ4zOthpPxSURpWzNI5YCbb:Mw5KtqIWxCbb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_643b8011
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "643b8011d3b45e05b8f2ce94e096aa3a2739b122d1080ace0d0285061b7affe6"
    family = "Mirai"
    file_name = "zaturaspc"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:11"
  condition:
    hash.sha256(0, filesize) == "643b8011d3b45e05b8f2ce94e096aa3a2739b122d1080ace0d0285061b7affe6"
}
```

### Sample 77: `03f9567f561963ec`

| Field | Value |
|---|---|
| SHA-256 | `03f9567f561963ec34f107968913734e4f70e73a6ce5048369c2aa7376d43063` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-18 01:38:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `02bda636d506e71d3747ec90e7e9141e` |
| SHA-1 | `cb93a8be806c8b53302f200a98973c10f300c77f` |
| SHA-256 | `03f9567f561963ec34f107968913734e4f70e73a6ce5048369c2aa7376d43063` |
| SHA3-384 | `d477d1e2075e8ceaaaba0150461d915914fa24b3a99d2d507f58bc083ac51af8c727e63a58da526736cdf9f5d7086434` |
| TLSH | `T1A7E40876BD82D891C4D466BAEA5ED1C83343637CC2EA3406AD06873566CF95E4F3EB40` |
| TELFHASH | `t1363142244c5c28b8f2e2e1d8cafab7239879155bb74831e2c6a5f85e9f075c15836d0b` |
| SSDEEP | `12288:RTGagOHObW4PP5Q+rg7oP58gIjnykgbU2/oRLv5oZnsK9p4juFcbq:RT4yoXE7o7gKtsM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_03f9567f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03f9567f561963ec34f107968913734e4f70e73a6ce5048369c2aa7376d43063"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:08"
  condition:
    hash.sha256(0, filesize) == "03f9567f561963ec34f107968913734e4f70e73a6ce5048369c2aa7376d43063"
}
```

### Sample 78: `d106dc231a91f98c`

| Field | Value |
|---|---|
| SHA-256 | `d106dc231a91f98c96b9131a5dd8a2b0f3fb83db9f6dee6bb09280b72ca18170` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-18 01:38:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff025c051ced838ad6f85bbbdcbfbc29` |
| SHA-1 | `01c43985b46b76e9c65db1934dfb7f672c922be1` |
| SHA-256 | `d106dc231a91f98c96b9131a5dd8a2b0f3fb83db9f6dee6bb09280b72ca18170` |
| SHA3-384 | `f99b45fec24f451246a5fb74af6828c1e190326c99be1f79d00035e85ef0bd0510d98224a1ee297f035f5b46946e3f4d` |
| TLSH | `T1ACE48C83E651E530E8220070535EDBA6DD71763060938CC7FBD12FF5EA66AC1964B73A` |
| TELFHASH | `t1deb1d7604c6d48e976f66860c2dfa3b6f82570be76903af0d580f8b53e689c4142bd5e` |
| SSDEEP | `12288:l3KRLtl5YMlC897Awfbev/5ApwlCmzzT9Gg:lmP5H08979s/OsC0zJG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_d106dc23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d106dc231a91f98c96b9131a5dd8a2b0f3fb83db9f6dee6bb09280b72ca18170"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:06"
  condition:
    hash.sha256(0, filesize) == "d106dc231a91f98c96b9131a5dd8a2b0f3fb83db9f6dee6bb09280b72ca18170"
}
```

### Sample 79: `0fe79d6f68d8ed14`

| Field | Value |
|---|---|
| SHA-256 | `0fe79d6f68d8ed14b7b8a6a0bc77934633af424e61d49fb3c7a0b81d4354fe02` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-12-18 01:38:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db9a8fece33f78050e7fdc47a5d29c82` |
| SHA-1 | `12d98b5c32e9f344da8d49859c93fed7c686e7ab` |
| SHA-256 | `0fe79d6f68d8ed14b7b8a6a0bc77934633af424e61d49fb3c7a0b81d4354fe02` |
| SHA3-384 | `4a512a27841b90f626ab4604178b972d4e05d08e659325c987ab6fb8968223e18182fbc3c5fbfcf1f62d64f3852b0001` |
| TLSH | `T1D4256C06EF541FDBC4AFCF34892E835F14EDC89702D2A63961BCC96CBA897494AC7548` |
| TELFHASH | `t159f02e9d097c2e19575379742edc90b2a8078476df2f0f1289258715311d0d599494bb` |
| SSDEEP | `24576:Dyzqyec4usHXsfS3lGLo1+ulfC3UmkvIJ9y7w6xhieGcivmHtDH:fxcSj03UmkvITyMuivmH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_0fe79d6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fe79d6f68d8ed14b7b8a6a0bc77934633af424e61d49fb3c7a0b81d4354fe02"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:03"
  condition:
    hash.sha256(0, filesize) == "0fe79d6f68d8ed14b7b8a6a0bc77934633af424e61d49fb3c7a0b81d4354fe02"
}
```

### Sample 80: `820193f5f532b595`

| Field | Value |
|---|---|
| SHA-256 | `820193f5f532b5959d011a599bbeef24681bcd786d119752171f2645bb47e7ac` |
| Family label | `Mirai` |
| File name | `riscv32` |
| File type | `elf` |
| First seen | `2026-12-18 01:35:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1879d909c09b6d630bbcfabc5accb6bd` |
| SHA-1 | `7dae88772d09beba603f13e330586390825d1097` |
| SHA-256 | `820193f5f532b5959d011a599bbeef24681bcd786d119752171f2645bb47e7ac` |
| SHA3-384 | `4dd5c156574bfd38a0e8061011ed65b94e36dedbd53cacf20d1135c1d863ff632552079d168327f20e6184507c5a30e6` |
| TLSH | `T10614F16CF4432B2EC0272AF80588DC4F86B4383BBBB3E544559A7639663D6E50F58DE1` |
| SSDEEP | `6144:kMliHu0dKPklxOd1Xfp1VPKuxY+anqBU6j7:HSH2T1u+9BU6v` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_080_820193f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "820193f5f532b5959d011a599bbeef24681bcd786d119752171f2645bb47e7ac"
    family = "Mirai"
    file_name = "riscv32"
    file_type = "elf"
    first_seen = "2026-12-18 01:35:10"
  condition:
    hash.sha256(0, filesize) == "820193f5f532b5959d011a599bbeef24681bcd786d119752171f2645bb47e7ac"
}
```

### Sample 81: `1aa6ee529b234731`

| Field | Value |
|---|---|
| SHA-256 | `1aa6ee529b234731ffadcab58f73a3ea88ec2567b3c705193ef2c87cc9ccd40e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:35:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2bc71088a062c72fa70015dbab758e6d` |
| SHA-1 | `f30317680a1961b7a374fe4d6e11eed983b14a01` |
| SHA-256 | `1aa6ee529b234731ffadcab58f73a3ea88ec2567b3c705193ef2c87cc9ccd40e` |
| SHA3-384 | `ad543e110d196e29a79ca1dbda652e1b26b254dcc2987548235277bbcd0f551838dacc52cbd6ed7b1832a58d263c9d74` |
| TLSH | `T158556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSc:SDjxB4m5n8XlaPWi+d+a4TjxQP4q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_081_1aa6ee52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1aa6ee529b234731ffadcab58f73a3ea88ec2567b3c705193ef2c87cc9ccd40e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:35:08"
  condition:
    hash.sha256(0, filesize) == "1aa6ee529b234731ffadcab58f73a3ea88ec2567b3c705193ef2c87cc9ccd40e"
}
```

### Sample 82: `34d73a10fd8f33f4`

| Field | Value |
|---|---|
| SHA-256 | `34d73a10fd8f33f4171861e54d5de68e0f86a57180a43953803c04eff887fbc3` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-18 01:35:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0bab4daa49a1d53b062ac3e4a3e8e88d` |
| SHA-1 | `fe1f7283871af48c005cfb8dfebe598b1daaa8be` |
| SHA-256 | `34d73a10fd8f33f4171861e54d5de68e0f86a57180a43953803c04eff887fbc3` |
| SHA3-384 | `dda40c34583a7f4ad59c3db68fbca362f8193d1a227760e40af9cd8621f138932854deb9fe1c1f231dd57a4e32fbdd1a` |
| TLSH | `T176446B10FB2849A3C2820EB04A3707F6D3A2559159F9F50D6D0ABF361672E3BA5CB7C5` |
| SSDEEP | `6144:/4WPt9m3rfzKZI5vwkzH7/Pa002D//7JBiOgA80wB8iExDBlJfdDZ4eHir:TFgmK5iDY/PivB4Nl8r` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_34d73a10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34d73a10fd8f33f4171861e54d5de68e0f86a57180a43953803c04eff887fbc3"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-18 01:35:05"
  condition:
    hash.sha256(0, filesize) == "34d73a10fd8f33f4171861e54d5de68e0f86a57180a43953803c04eff887fbc3"
}
```

### Sample 83: `62941eae5c8cec96`

| Field | Value |
|---|---|
| SHA-256 | `62941eae5c8cec9687c7a0a0654d001bf0f0e2c23929f222dce6f3312a32677b` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:34:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e2af10f381950537811c56f80bee016` |
| SHA-1 | `f512ac691220bc5cd348cc7eddb1de25c2a8ff14` |
| SHA-256 | `62941eae5c8cec9687c7a0a0654d001bf0f0e2c23929f222dce6f3312a32677b` |
| SHA3-384 | `ce14c573e3b21cde0e257940b439c6e16535b513bb3b35dad5c6dad85ab37991b2f38166becc9dbc7ca77bd21c67c5e6` |
| TLSH | `T11C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSb:SDjxB4m5n8XlaPWi+d+a4TjxQP4R` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_083_62941eae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62941eae5c8cec9687c7a0a0654d001bf0f0e2c23929f222dce6f3312a32677b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:34:04"
  condition:
    hash.sha256(0, filesize) == "62941eae5c8cec9687c7a0a0654d001bf0f0e2c23929f222dce6f3312a32677b"
}
```

### Sample 84: `4c649649ab9a1df2`

| Field | Value |
|---|---|
| SHA-256 | `4c649649ab9a1df2a60050db19ba01bf2556d63f28f442a3abb6099423dc2a23` |
| Family label | `Mirai` |
| File name | `riscv64` |
| File type | `elf` |
| First seen | `2026-12-18 01:33:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a6a2736172526df33131b1d2d8568bc` |
| SHA-1 | `4af507d1717b824a207c53198082c00ce73af2a8` |
| SHA-256 | `4c649649ab9a1df2a60050db19ba01bf2556d63f28f442a3abb6099423dc2a23` |
| SHA3-384 | `de3fe8a337acd1dc1409f5d98d03b1010cbc083d579525ba660be4156ddc26b45d900986e20a07ad3662583d35a08a2d` |
| TLSH | `T1EA14E1A8A021BE6FC11E757C51AC086E91911C633B66E20F41C0F23CA9FE6E45F5D9F6` |
| SSDEEP | `3072:ew8jPdNRrf3Az8Zw2SxjRgs1RpRG+ged6SOcwlVvjxTP7ma1eQAy29hWuHjvfb:ojVNRrfKEwRjRgQlGOmVTP7/eK29h` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_4c649649
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c649649ab9a1df2a60050db19ba01bf2556d63f28f442a3abb6099423dc2a23"
    family = "Mirai"
    file_name = "riscv64"
    file_type = "elf"
    first_seen = "2026-12-18 01:33:03"
  condition:
    hash.sha256(0, filesize) == "4c649649ab9a1df2a60050db19ba01bf2556d63f28f442a3abb6099423dc2a23"
}
```

### Sample 85: `4650d28c54200725`

| Field | Value |
|---|---|
| SHA-256 | `4650d28c54200725a0d601a5e25e46d2baeecfbf29f5c56580dc70313cd391ca` |
| Family label | `Mirai` |
| File name | `zaturaarm5` |
| File type | `elf` |
| First seen | `2026-12-18 01:31:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c45d9eed63ec8d11681017edb95e730d` |
| SHA-1 | `b9d885a68abbdcce648f71b72e184b4be846f6cb` |
| SHA-256 | `4650d28c54200725a0d601a5e25e46d2baeecfbf29f5c56580dc70313cd391ca` |
| SHA3-384 | `31c055f6455f9039b984a0a4fed91be6f31b878de13cbc9f539e3aac7e3264e3a4357789f1ece321eb6f7d627ec95f06` |
| TLSH | `T146531A91BC929666C6D02376FB6E51CC336263A8D2EF3213CC155F147B8A91F0E77A41` |
| TELFHASH | `t140e0c640ed72da2c98c39ab0ec8803e88203632b200b8b30df60c7d0c43f008e218e0a` |
| SSDEEP | `1536:F68pxGvI7tDl1uzuWFQlRRzJIaRhxhSAg:F6qGvIhDoFQlRRzNRhXg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_4650d28c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4650d28c54200725a0d601a5e25e46d2baeecfbf29f5c56580dc70313cd391ca"
    family = "Mirai"
    file_name = "zaturaarm5"
    file_type = "elf"
    first_seen = "2026-12-18 01:31:06"
  condition:
    hash.sha256(0, filesize) == "4650d28c54200725a0d601a5e25e46d2baeecfbf29f5c56580dc70313cd391ca"
}
```

### Sample 86: `169707ad34ed9d29`

| Field | Value |
|---|---|
| SHA-256 | `169707ad34ed9d29b50f7196fed6f27d64744ab7a457e1c11a6af6baa2bbf7c8` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-18 01:31:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a770ec83f1f17d005480aa35f644d03d` |
| SHA-1 | `c50e3d58022dfb53099a3055eeb83ea65969afae` |
| SHA-256 | `169707ad34ed9d29b50f7196fed6f27d64744ab7a457e1c11a6af6baa2bbf7c8` |
| SHA3-384 | `acc228b2087e5bd9767b48da3450f26e2648c6c2699fe32c1c67cd3cf36b003b622351088ff07770a181f33e751a318a` |
| TLSH | `T1E804BE84F480CE99C6D860BEFA1D428D73030B6DF6D9B506EA216F7936FB4568F36841` |
| SSDEEP | `3072:2fIHKNg5foAeMXx7b39MBljukMwKprauzHaxiqdQqK0lqbILKYZwg9fdk/30GPS6:2fIB5VJJb3CLjukW2S3lILKYZwg9fdkJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_169707ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "169707ad34ed9d29b50f7196fed6f27d64744ab7a457e1c11a6af6baa2bbf7c8"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-18 01:31:04"
  condition:
    hash.sha256(0, filesize) == "169707ad34ed9d29b50f7196fed6f27d64744ab7a457e1c11a6af6baa2bbf7c8"
}
```

### Sample 87: `c6ece9ad47081aaa`

| Field | Value |
|---|---|
| SHA-256 | `c6ece9ad47081aaa5fb580c3ea0ba40c965a0cbc245393b01f02091c77a9c2f7` |
| Family label | `Mirai` |
| File name | `leap.sh` |
| File type | `sh` |
| First seen | `2026-12-18 01:29:12` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f0cf77b0be95f24b33a511a88d57910b` |
| SHA-1 | `d502a559b73205591faef9a0e17e6c4cea924b90` |
| SHA-256 | `c6ece9ad47081aaa5fb580c3ea0ba40c965a0cbc245393b01f02091c77a9c2f7` |
| SHA3-384 | `cd38476502a44248f01761434869b711228aeb4b818ba782d6eef4eb0ff15c6a71f4b6b3e2033933d9be42b80577d2ef` |
| TLSH | `T1902255D2BDAA923136BA803C6BC9649476C7282B04297814B45FBD742F7C519B17837B` |
| SSDEEP | `192:IBNcDOu9phOuRaFxVmG65iz/vwdgVqK1piBaLsKhKEXsyFIE:Iz4BS4QJVqK1fDP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_c6ece9ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6ece9ad47081aaa5fb580c3ea0ba40c965a0cbc245393b01f02091c77a9c2f7"
    family = "Mirai"
    file_name = "leap.sh"
    file_type = "sh"
    first_seen = "2026-12-18 01:29:12"
  condition:
    hash.sha256(0, filesize) == "c6ece9ad47081aaa5fb580c3ea0ba40c965a0cbc245393b01f02091c77a9c2f7"
}
```

### Sample 88: `3c9d9c1c6d309918`

| Field | Value |
|---|---|
| SHA-256 | `3c9d9c1c6d309918f4558a94041c5b18d951d03171aa85b4967d45c92e4e0cdb` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:29:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `684ba21527349c2e083ed08e5734c127` |
| SHA-1 | `75a5a9ac63648b92c3b4a19ac63a41e9cdba59fa` |
| SHA-256 | `3c9d9c1c6d309918f4558a94041c5b18d951d03171aa85b4967d45c92e4e0cdb` |
| SHA3-384 | `479ce891f8e8265d4b1b168baf86881d3c2d561794d546db9035d4568d683e7128239eb19bd013eceb3b8c1c5c167c3c` |
| TLSH | `T1BD556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSx:SDjxB4m5n8XlaPWi+d+a4TjxQP4v` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_088_3c9d9c1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c9d9c1c6d309918f4558a94041c5b18d951d03171aa85b4967d45c92e4e0cdb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:29:09"
  condition:
    hash.sha256(0, filesize) == "3c9d9c1c6d309918f4558a94041c5b18d951d03171aa85b4967d45c92e4e0cdb"
}
```

### Sample 89: `e416933c860c3958`

| Field | Value |
|---|---|
| SHA-256 | `e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:29:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2699f5acb73c8216b5239587d868da76` |
| SHA-1 | `dfe79367cdd81646efae97dccfd8be2be0b7193f` |
| SHA-256 | `e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a` |
| SHA3-384 | `8831e398b9617458886799827d47e193d7bc4fa844ee62fe6662a18a4e020f51ab1c7e4c86d0d429102080132cf20cbc` |
| TLSH | `T159155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8Mplh:qmShf4OTjMgXSJhBXEsVrmz9MOup1Khm` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_089_e416933c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:29:07"
  condition:
    hash.sha256(0, filesize) == "e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a"
}
```

### Sample 90: `501459efff9f999d`

| Field | Value |
|---|---|
| SHA-256 | `501459efff9f999dfbfc9e126f479d18c5e0ae916ccb7154693ecdfa5f84aa86` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-18 01:29:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `53236cd77a33450bf1b0b2640ad1d3bd` |
| SHA-1 | `576903e6a20f32767d94ce76fe3e96f9b7400133` |
| SHA-256 | `501459efff9f999dfbfc9e126f479d18c5e0ae916ccb7154693ecdfa5f84aa86` |
| SHA3-384 | `bf93f74fbd4350d4867268d1b3c19fd61ad8de1e9af749e8d4b77176594768de5764624e192d6bd6aaceede0a06d666d` |
| TLSH | `T153458C2AB2B2B6BCD047C03057DBC7A14531F0756A322D7B32C4DB353EA6DA56359B22` |
| TELFHASH | `t17df02edd0a7c2e195b5379742edc90f1a9078477df2e0f128926c715311d0d5d9494bb` |
| SSDEEP | `24576:PayH9pNgSXo5cq3iw1Z4j26kvD8301ZZvvB5kZ:1pNgsY9Z4lgEsrv6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_501459ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "501459efff9f999dfbfc9e126f479d18c5e0ae916ccb7154693ecdfa5f84aa86"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-18 01:29:04"
  condition:
    hash.sha256(0, filesize) == "501459efff9f999dfbfc9e126f479d18c5e0ae916ccb7154693ecdfa5f84aa86"
}
```

### Sample 91: `e4b0e9a68aedc3e6`

| Field | Value |
|---|---|
| SHA-256 | `e4b0e9a68aedc3e60cd8d457ef86510661bd9a66d7bf8481f185dc5cf1a7ac02` |
| Family label | `Mirai` |
| File name | `arm6` |
| File type | `elf` |
| First seen | `2026-12-18 01:27:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83c6f914399961c708f8591b04aaf8d2` |
| SHA-1 | `9a2340f8230db8800c21dc73a290a9fa8e86de5e` |
| SHA-256 | `e4b0e9a68aedc3e60cd8d457ef86510661bd9a66d7bf8481f185dc5cf1a7ac02` |
| SHA3-384 | `6a99179d96abdc90e9bef7d802a3dc370462fc340d5cfcccc6684c4fb75c3abce731752ed902b46f80c55cc0cbd6728a` |
| TLSH | `T11FE417BABD82D852C5C065BAFA9ED2C4338353B8D3EB3406DD05872666CF94D4E3E641` |
| SSDEEP | `12288:tCqB4KKYXHgT0iFCqF4HGOQ9QXufaExLVVKXfqaKvQw8fW:tCocC44HMlGD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_e4b0e9a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4b0e9a68aedc3e60cd8d457ef86510661bd9a66d7bf8481f185dc5cf1a7ac02"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-18 01:27:05"
  condition:
    hash.sha256(0, filesize) == "e4b0e9a68aedc3e60cd8d457ef86510661bd9a66d7bf8481f185dc5cf1a7ac02"
}
```

### Sample 92: `619596f57a5b79b4`

| Field | Value |
|---|---|
| SHA-256 | `619596f57a5b79b42f21a44692a5db4910d6d3708691285daa94ed6c77ef9b6a` |
| Family label | `Mirai` |
| File name | `mips64el` |
| File type | `elf` |
| First seen | `2026-12-18 01:26:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba3f7288f7cc9f4d5e095f15590d30fd` |
| SHA-1 | `da7fb0b475fd41c2089679c93da25a84ff50b00c` |
| SHA-256 | `619596f57a5b79b42f21a44692a5db4910d6d3708691285daa94ed6c77ef9b6a` |
| SHA3-384 | `8f1788f9663bdd06c514bb592107658019c45b7b4ff94bc8d37dc337c71be1e8a412ebe2b5e83e29037956eac4115013` |
| TLSH | `T14B150792EF441F97DFDC0B3080FEDF568FD894452163CA6E952CC98ABE5CA528E1588C` |
| SSDEEP | `12288:9zraRBM8arGlTMNdSLu+Bfx6cX/PHJMRqlus4QXHFZVLJ:9KzM824u4FMmusHV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_619596f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "619596f57a5b79b42f21a44692a5db4910d6d3708691285daa94ed6c77ef9b6a"
    family = "Mirai"
    file_name = "mips64el"
    file_type = "elf"
    first_seen = "2026-12-18 01:26:07"
  condition:
    hash.sha256(0, filesize) == "619596f57a5b79b42f21a44692a5db4910d6d3708691285daa94ed6c77ef9b6a"
}
```

### Sample 93: `97e8732d2c98d437`

| Field | Value |
|---|---|
| SHA-256 | `97e8732d2c98d437b1bd86a83961bbc55cf808f0bdd480c9a3ff63491fc5d4ce` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:26:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0a1581057c7441d6e0025cd8151ea18` |
| SHA-1 | `486c1298c7aa72e47c5633e489da5cc4a8276dac` |
| SHA-256 | `97e8732d2c98d437b1bd86a83961bbc55cf808f0bdd480c9a3ff63491fc5d4ce` |
| SHA3-384 | `8b8dcabfa7c0cc97469999bae70d6c853dd35472c246214643b194d2e79cdfcbcacff1ee01e9ee2d6bf1854a24edde85` |
| TLSH | `T159556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSU:SDjxB4m5n8XlaPWi+d+a4TjxQP4m` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_093_97e8732d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97e8732d2c98d437b1bd86a83961bbc55cf808f0bdd480c9a3ff63491fc5d4ce"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:26:04"
  condition:
    hash.sha256(0, filesize) == "97e8732d2c98d437b1bd86a83961bbc55cf808f0bdd480c9a3ff63491fc5d4ce"
}
```

### Sample 94: `51ee45e2ff5753c9`

| Field | Value |
|---|---|
| SHA-256 | `51ee45e2ff5753c9a5edb08f53cd26c2dccd71252f545ae19df06a49fc8e0dde` |
| Family label | `Mirai` |
| File name | `51ee45e2ff5753c9.bin` |
| File type | `elf` |
| First seen | `2026-12-18 01:25:02` |
| Reporter | `Tuxxin` |
| Tags | `elf, gafgyt, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d40f7d8cff3863c1a9c3e919bf227d78` |
| SHA-1 | `4264259c43c795b32ab22ee215f4496ccb44f36a` |
| SHA-256 | `51ee45e2ff5753c9a5edb08f53cd26c2dccd71252f545ae19df06a49fc8e0dde` |
| SHA3-384 | `82c5dd087fe1d62979c710b55d97a0b3f8e2979b2ba481753aadab5311a08b8ef7e7cbe50a5ce8291b884fc4045cdb85` |
| TLSH | `T114D37C8AE783D0F6D8560570102BF7776632E57A1122DA87D7F4ED36EC22E02950A77C` |
| TELFHASH | `t1474136b61e7266ec73d09905c31b3721de29d17b395031bd06b126c433f6d1263aacb9` |
| SSDEEP | `3072:9HPQ3krkhYWreXAgwiyMREtkpY6oTaXIRQCH5eFqRCf13:9MUkG6eXAaJYTTaNFkRCfp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_51ee45e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51ee45e2ff5753c9a5edb08f53cd26c2dccd71252f545ae19df06a49fc8e0dde"
    family = "Mirai"
    file_name = "51ee45e2ff5753c9.bin"
    file_type = "elf"
    first_seen = "2026-12-18 01:25:02"
  condition:
    hash.sha256(0, filesize) == "51ee45e2ff5753c9a5edb08f53cd26c2dccd71252f545ae19df06a49fc8e0dde"
}
```

### Sample 95: `68f935517a60ffa5`

| Field | Value |
|---|---|
| SHA-256 | `68f935517a60ffa555ddff927411670d223393c884aff285ce8e828fe27ab366` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-12-18 01:24:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8d600226dc8890b39473eb3b0e25563` |
| SHA-1 | `ede12a7491ad2ad7ff3ac5bde47fd0c5fd8e7471` |
| SHA-256 | `68f935517a60ffa555ddff927411670d223393c884aff285ce8e828fe27ab366` |
| SHA3-384 | `a4eb059da4fb8941e14628b9c4108136e1bce9baf70e31c7fbef5405a1e106c4a2beeb79ae5cfd0e59c4e1a4dc114e63` |
| TLSH | `T16E547D67EE741FDFC42DCF30827E865719AD08D6D6C24329A27C9C4877AA3624AC395C` |
| SSDEEP | `6144:LFls7jzCSTCb/4w+zU+TWoNxy2ilSe5F3G35dYrYQk4/7NX/i7z05:LgfC8Tw+w+TWomVlSKrZkf05` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_68f93551
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68f935517a60ffa555ddff927411670d223393c884aff285ce8e828fe27ab366"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-18 01:24:07"
  condition:
    hash.sha256(0, filesize) == "68f935517a60ffa555ddff927411670d223393c884aff285ce8e828fe27ab366"
}
```

### Sample 96: `c63cdba9751608d5`

| Field | Value |
|---|---|
| SHA-256 | `c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99` |
| Family label | `unknown` |
| File name | `c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99` |
| File type | `gz` |
| First seen | `2026-12-18 01:23:32` |
| Reporter | `chka` |
| Tags | `archive, gz, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `55729e008f486bb019cb6a67ed208eb0` |
| SHA-1 | `4d4e0d04c7ec546f4f94bc32a80832cdbae8012a` |
| SHA-256 | `c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99` |
| SHA3-384 | `26afb402506407ac42244c119fbe6ce282c995854414ae7c179bffb42c9a1405fcae4f99ed60daa0c00df5de4f5c0c5a` |
| TLSH | `T117063353593BCDAC4F8811778DE145C8567632F824A404B23C6BAB259B4B74BB3FF4A2` |
| SSDEEP | `98304:S/uWIK0xpivSVlWtOLte6eQqlkj4z4EkyfCU:S/TIK0tuQqs4UEkyh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_c63cdba9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99"
    family = "unknown"
    file_name = "c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99"
    file_type = "gz"
    first_seen = "2026-12-18 01:23:32"
  condition:
    hash.sha256(0, filesize) == "c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99"
}
```

### Sample 97: `f88741fa32650f62`

| Field | Value |
|---|---|
| SHA-256 | `f88741fa32650f623c848cb93310fe70cf8707b4be3bb5e83dbb68d1ac9cb17f` |
| Family label | `Mirai` |
| File name | `zaturaarm6` |
| File type | `elf` |
| First seen | `2026-12-18 01:23:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94a9683381c4231562d65685fe152c2b` |
| SHA-1 | `74616c80b28c33f952939c5a9e04d829da1ef76e` |
| SHA-256 | `f88741fa32650f623c848cb93310fe70cf8707b4be3bb5e83dbb68d1ac9cb17f` |
| SHA3-384 | `9cf73b1811e5503b5bb27c055aa8f629e242eab97e6956675a5e94bf55d2f8131bbf5a063dbc31d27df869d31780fde6` |
| TLSH | `T1B273E796B9918A11C5D413BAFE2E118D33136778E3EF72139D205F25778796B0E3B902` |
| TELFHASH | `t1a7f0c0a3cb44698c95e1821aeeeb210d03a536be532618a7918dd54f862a4e0700a03a` |
| SSDEEP | `1536:TEVn9bisULjFi2eRg0q37xBLOd5aoJGfhfOxRP+yT7IhKQd9i+kQecG:TltliBq0e7xByDnJGJfAqkQecG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_f88741fa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f88741fa32650f623c848cb93310fe70cf8707b4be3bb5e83dbb68d1ac9cb17f"
    family = "Mirai"
    file_name = "zaturaarm6"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:12"
  condition:
    hash.sha256(0, filesize) == "f88741fa32650f623c848cb93310fe70cf8707b4be3bb5e83dbb68d1ac9cb17f"
}
```

### Sample 98: `363b6a8a2dfba1b1`

| Field | Value |
|---|---|
| SHA-256 | `363b6a8a2dfba1b1c122c50a9e10e37dadca43554eb0a0b6685453fb26b19d1f` |
| Family label | `Mirai` |
| File name | `zaturam68k` |
| File type | `elf` |
| First seen | `2026-12-18 01:23:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2eac603960feb365f09ce0f168be2215` |
| SHA-1 | `6f11e2e21ea4069944d9aff75c3d1334b02670f2` |
| SHA-256 | `363b6a8a2dfba1b1c122c50a9e10e37dadca43554eb0a0b6685453fb26b19d1f` |
| SHA3-384 | `adbb5a16e1b3be804299f623bdaac384271b16cbef95c8d72cff32fb0917f0de7ae376bb2f7d0e567961115d6fa104e0` |
| TLSH | `T19D535CD6A4019E7CF84FEBBA81164A09F576B35144430F3767ABFCE36D722984E22D42` |
| SSDEEP | `1536:N2YRvA/lhq6gjHSjZRe/+lQH1qUiLYIhuEKuL8uw:NjRvklPgjyjG+lQVLifupua` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_363b6a8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "363b6a8a2dfba1b1c122c50a9e10e37dadca43554eb0a0b6685453fb26b19d1f"
    family = "Mirai"
    file_name = "zaturam68k"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:09"
  condition:
    hash.sha256(0, filesize) == "363b6a8a2dfba1b1c122c50a9e10e37dadca43554eb0a0b6685453fb26b19d1f"
}
```

### Sample 99: `9791a338ccd5ac9b`

| Field | Value |
|---|---|
| SHA-256 | `9791a338ccd5ac9b4808c08232a496dcdd86356745e82bcf8360d932b7228cde` |
| Family label | `Mirai` |
| File name | `zaturampsl` |
| File type | `elf` |
| First seen | `2026-12-18 01:23:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49ee331f9be6c2038fef8b965a888940` |
| SHA-1 | `abf67d238f553279408445d95c45a46ddc3e8da8` |
| SHA-256 | `9791a338ccd5ac9b4808c08232a496dcdd86356745e82bcf8360d932b7228cde` |
| SHA3-384 | `15198ae135bc9bcf5f997337840c6f975668ce54237c39ea2010766d57126fa9a3a73973af46a911032422bf5bc1ee4b` |
| TLSH | `T1F983B60ABF651FB7E86FDD334AA9174525CC650B21A83F3A7934D818F60B25B19E3870` |
| SSDEEP | `1536:+G0dOczmS0xTxobFP2OQMoDpUXuooWFm2WXCf95fo:6dOcK8eaYmo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_9791a338
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9791a338ccd5ac9b4808c08232a496dcdd86356745e82bcf8360d932b7228cde"
    family = "Mirai"
    file_name = "zaturampsl"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:07"
  condition:
    hash.sha256(0, filesize) == "9791a338ccd5ac9b4808c08232a496dcdd86356745e82bcf8360d932b7228cde"
}
```

### Sample 100: `b8a539aff1eddf90`

| Field | Value |
|---|---|
| SHA-256 | `b8a539aff1eddf90a83d8b49774685b3a55d429400a8907f9c0edd2f65c1e6fa` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-18 01:23:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a21c5afa8e2e224dc614e1b92497c48e` |
| SHA-1 | `344ec780fc57f964ba89e46dcb96cb921374399e` |
| SHA-256 | `b8a539aff1eddf90a83d8b49774685b3a55d429400a8907f9c0edd2f65c1e6fa` |
| SHA3-384 | `8646aa5d31027ea145f0257f7298b2e80cbe734806f3a45a93d64f4d3565db6ace571aa701f10d8a1d31eb71beae8f04` |
| TLSH | `T1E0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSq:SDjxB4m5n8XlaPWi+d+a4TjxQP4o` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_100_b8a539af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8a539aff1eddf90a83d8b49774685b3a55d429400a8907f9c0edd2f65c1e6fa"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:05"
  condition:
    hash.sha256(0, filesize) == "b8a539aff1eddf90a83d8b49774685b3a55d429400a8907f9c0edd2f65c1e6fa"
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
 * Generated: 2026-12-18T05:36:31.798355+00:00
 */

rule MalwareBazaar_unknown_001_bbe2da21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbe2da210001aa458ac5d3d2fe48781b8f6ad48b816c3628e96d1dc1d61e93b6"
    family = "unknown"
    file_name = "svc_ah_safe.exe"
    file_type = "exe"
    first_seen = "2026-12-18 05:34:23"
  condition:
    hash.sha256(0, filesize) == "bbe2da210001aa458ac5d3d2fe48781b8f6ad48b816c3628e96d1dc1d61e93b6"
}

rule MalwareBazaar_unknown_002_363da37e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "363da37ea8c885be608e92ee304c7e9b20ddd40b371504a22d1d6847dc2443dc"
    family = "unknown"
    file_name = "ZwnNY1j74Kk5.apk"
    file_type = "apk"
    first_seen = "2026-12-18 04:57:21"
  condition:
    hash.sha256(0, filesize) == "363da37ea8c885be608e92ee304c7e9b20ddd40b371504a22d1d6847dc2443dc"
}

rule MalwareBazaar_unknown_003_aac87efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6"
    family = "unknown"
    file_name = "aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6.exe"
    file_type = "dll"
    first_seen = "2026-12-18 04:52:51"
  condition:
    hash.sha256(0, filesize) == "aac87efea5de5c7a1e0e61b0418cd766006935bd731a6c94ed96575845684ee6"
}

rule MalwareBazaar_ConnectWise_004_854698c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3"
    family = "ConnectWise"
    file_name = "854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3.msi"
    file_type = "msi"
    first_seen = "2026-12-18 04:51:15"
  condition:
    hash.sha256(0, filesize) == "854698c1ee6eb7a6dc42d84d39dac82300aff603140433f5b1c2a0324d6807b3"
}

rule MalwareBazaar_ConnectWise_005_4ffb6164
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7"
    family = "ConnectWise"
    file_name = "4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7.msi"
    file_type = "msi"
    first_seen = "2026-12-18 04:51:08"
  condition:
    hash.sha256(0, filesize) == "4ffb61641c605fd2c2aa253d42146681fadea1f97377ce9400c7eca2f68708a7"
}

rule MalwareBazaar_Mirai_006_1b3da46f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289"
    family = "Mirai"
    file_name = "1b3da46f0c884aba.bin"
    file_type = "elf"
    first_seen = "2026-12-18 04:23:46"
  condition:
    hash.sha256(0, filesize) == "1b3da46f0c884abad07020669a3bcd6da8b8cbfb7ebacafe9598e3ea94593289"
}

rule MalwareBazaar_RemcosRAT_007_6f744342
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305"
    family = "RemcosRAT"
    file_name = "PETRONAS Chemicals Group Berhad.js"
    file_type = "js"
    first_seen = "2026-12-18 03:27:04"
  condition:
    hash.sha256(0, filesize) == "6f7443423bd9b54f6cfd7079a8d4a57ed2c2d26a7e0cb6d6bb5525c95c633305"
}

rule MalwareBazaar_Mirai_008_1bf308c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd"
    family = "Mirai"
    file_name = "1bf308c89f31e5df.bin"
    file_type = "elf"
    first_seen = "2026-12-18 03:24:48"
  condition:
    hash.sha256(0, filesize) == "1bf308c89f31e5df6f2d30fb120800f8e034dbe152ccc51c617729a5997c63bd"
}

rule MalwareBazaar_Expiro_009_289bf09f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa"
    family = "Expiro"
    file_name = "RFQ  from JDW GROUP -# J-230512-31246 - 111553 - 3124.js"
    file_type = "js"
    first_seen = "2026-12-18 03:20:06"
  condition:
    hash.sha256(0, filesize) == "289bf09fbc858a4c816e34b07b68124bfc620a328a073ed81ff22b2b7bd9fcfa"
}

rule MalwareBazaar_unknown_010_fe6a94bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 03:02:04"
  condition:
    hash.sha256(0, filesize) == "fe6a94bc844cd2ee740a972207a6cb67dae002737bf02e4ec6a2366f82169b84"
}

rule MalwareBazaar_Prometei_011_a1c11e91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1c11e9105e5a9cc8d7760abced9ce42d12cbcd36d9eceba128bf89a8fcdefe7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 02:58:03"
  condition:
    hash.sha256(0, filesize) == "a1c11e9105e5a9cc8d7760abced9ce42d12cbcd36d9eceba128bf89a8fcdefe7"
}

rule MalwareBazaar_unknown_012_00f56eab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602"
    family = "unknown"
    file_name = "00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:42:35"
  condition:
    hash.sha256(0, filesize) == "00f56eab7367e27837e9bc721439c4e9b1a9434d1970dab575e6abd4d8df8602"
}

rule MalwareBazaar_unknown_013_5e495a4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450"
    family = "unknown"
    file_name = "5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:41:12"
  condition:
    hash.sha256(0, filesize) == "5e495a4bc9c2ad8528474117a1a10890bcb5eaf607d436ffe19b672f2ad21450"
}

rule MalwareBazaar_unknown_014_a7a0935d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2"
    family = "unknown"
    file_name = "a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:41:08"
  condition:
    hash.sha256(0, filesize) == "a7a0935d8ceba21715737198de90c61425d19299b4592f9f768350739f6750c2"
}

rule MalwareBazaar_unknown_015_58e0ce88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d"
    family = "unknown"
    file_name = "58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:41:02"
  condition:
    hash.sha256(0, filesize) == "58e0ce880d6bdb7fd68d547d5ea62d0bf1e6c69c44c6e90346342e5bcf69d37d"
}

rule MalwareBazaar_unknown_016_32792431
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009"
    family = "unknown"
    file_name = "32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:46"
  condition:
    hash.sha256(0, filesize) == "32792431e2f7adb8b8afd81f02371b34c6c9244abfddc4af7dd835b791789009"
}

rule MalwareBazaar_unknown_017_fe0c261b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940"
    family = "unknown"
    file_name = "fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:42"
  condition:
    hash.sha256(0, filesize) == "fe0c261b4c062d273b098802cb2c17a46244ac07e194cce7904d415836277940"
}

rule MalwareBazaar_unknown_018_6c3bdb4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832"
    family = "unknown"
    file_name = "6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:37"
  condition:
    hash.sha256(0, filesize) == "6c3bdb4b4e682364ef52c420c83ab28f6af5d0576907a8b0dd36f6069f84b832"
}

rule MalwareBazaar_unknown_019_db4bc9d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e"
    family = "unknown"
    file_name = "db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:38:33"
  condition:
    hash.sha256(0, filesize) == "db4bc9d38d505acf625bc79bdeaafc329982828ab7f6725e014967b2fa3ebb7e"
}

rule MalwareBazaar_unknown_020_1c12974e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e"
    family = "unknown"
    file_name = "1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:37:42"
  condition:
    hash.sha256(0, filesize) == "1c12974eba3837c663e87042c8add47250ee7eeb09f825096d15674cb226681e"
}

rule MalwareBazaar_unknown_021_cb2e8dcc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7"
    family = "unknown"
    file_name = "cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:37:38"
  condition:
    hash.sha256(0, filesize) == "cb2e8dcc237c56758c31ad50757333803609cf845813557b9db21c69f0f723d7"
}

rule MalwareBazaar_unknown_022_9149b484
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575"
    family = "unknown"
    file_name = "9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:37:33"
  condition:
    hash.sha256(0, filesize) == "9149b48475f4df3ef181b7545281bdec8cba69e13a6294038a821eafec59b575"
}

rule MalwareBazaar_unknown_023_28dca19d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5"
    family = "unknown"
    file_name = "28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:36:02"
  condition:
    hash.sha256(0, filesize) == "28dca19d5d1678b42fa649fd838c04dad73a1089e17d2cbe70638d5dcaf702b5"
}

rule MalwareBazaar_unknown_024_3e0852a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488"
    family = "unknown"
    file_name = "3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488"
    file_type = "gz"
    first_seen = "2026-12-18 02:35:31"
  condition:
    hash.sha256(0, filesize) == "3e0852a749b2e32c05bb31cc9d221fd4f5430c6b0f4a0af204d6343b9d002488"
}

rule MalwareBazaar_unknown_025_92ec15dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e"
    family = "unknown"
    file_name = "92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:43"
  condition:
    hash.sha256(0, filesize) == "92ec15dc9dd5cf047412fa2664678596ac8b15940fe294bdee9a3688b453f08e"
}

rule MalwareBazaar_unknown_026_2f7ef22e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf"
    family = "unknown"
    file_name = "2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:37"
  condition:
    hash.sha256(0, filesize) == "2f7ef22e3e20b5240c70c42c36a797340861d5d31222d29bd20750f730fd37cf"
}

rule MalwareBazaar_unknown_027_2e7cf99f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4"
    family = "unknown"
    file_name = "2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:33"
  condition:
    hash.sha256(0, filesize) == "2e7cf99f526eca7055083aa63fb9b975495bc4c93c3314a055411044b90c44d4"
}

rule MalwareBazaar_unknown_028_825df314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1"
    family = "unknown"
    file_name = "825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:33:28"
  condition:
    hash.sha256(0, filesize) == "825df3148386f47f5c0339ed235aebc1925b075b166bfb3c0a6ec72bba45d4c1"
}

rule MalwareBazaar_unknown_029_f62dd977
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3"
    family = "unknown"
    file_name = "f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:32:28"
  condition:
    hash.sha256(0, filesize) == "f62dd97747a78e2218271daeb1ad757612dc2263256b012174fd09832b0829c3"
}

rule MalwareBazaar_unknown_030_c2acfd02
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e"
    family = "unknown"
    file_name = "c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:31:00"
  condition:
    hash.sha256(0, filesize) == "c2acfd02193c82e46dd38cb282c1963ffb06a72fa56e78fbef20f63896e03c1e"
}

rule MalwareBazaar_unknown_031_92b0c47a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f"
    family = "unknown"
    file_name = "92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:30:56"
  condition:
    hash.sha256(0, filesize) == "92b0c47adb16044fde301b377ff5fdf0a35b12c99b398a16062d67920b7f165f"
}

rule MalwareBazaar_unknown_032_8e24fb67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658"
    family = "unknown"
    file_name = "8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:28:35"
  condition:
    hash.sha256(0, filesize) == "8e24fb6728108a7b12cafba7d5f7e239405219023a8f54f070e573190055b658"
}

rule MalwareBazaar_unknown_033_25268a4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb"
    family = "unknown"
    file_name = "25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:28:30"
  condition:
    hash.sha256(0, filesize) == "25268a4abad5d2aac33a27c2fa6b296684df61a65eb3f8735059c1721cf67dbb"
}

rule MalwareBazaar_unknown_034_74dbacdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7"
    family = "unknown"
    file_name = "74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:28:25"
  condition:
    hash.sha256(0, filesize) == "74dbacdd42ef1762188744deff151f0d0f95c1a5ef2f5b4d0fd5003d8fa6d1f7"
}

rule MalwareBazaar_unknown_035_e969acb8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9"
    family = "unknown"
    file_name = "e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:27:32"
  condition:
    hash.sha256(0, filesize) == "e969acb88c62a7bbbd31dae80e212f2a57d9a64fb015805ac961495e02427ba9"
}

rule MalwareBazaar_unknown_036_ec3a5710
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427"
    family = "unknown"
    file_name = "ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:27:26"
  condition:
    hash.sha256(0, filesize) == "ec3a5710ba3674c9dc0c9c02308799ccab5e5c5eea68112a5cfbd410a2138427"
}

rule MalwareBazaar_unknown_037_3470d490
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715"
    family = "unknown"
    file_name = "3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:25:58"
  condition:
    hash.sha256(0, filesize) == "3470d490e1642124760bf3d485bc78d91dcee90da06d5c79039b083de31cd715"
}

rule MalwareBazaar_unknown_038_698c7bbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a"
    family = "unknown"
    file_name = "698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:25:53"
  condition:
    hash.sha256(0, filesize) == "698c7bbc14f9b3ec146d2a04dd82a943fd3e8b99191cf9ca839ad45f79277e9a"
}

rule MalwareBazaar_unknown_039_a0c269bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9"
    family = "unknown"
    file_name = "a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:23:31"
  condition:
    hash.sha256(0, filesize) == "a0c269bc19472b77a7b1e0537b2970bed170235746b32e4dd6940c5005566ec9"
}

rule MalwareBazaar_unknown_040_12a73188
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382"
    family = "unknown"
    file_name = "12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:23:25"
  condition:
    hash.sha256(0, filesize) == "12a73188f2fbb6204eb31f6a9a741453982e36e004c6058c65d34fc72ada2382"
}

rule MalwareBazaar_Mirai_041_0d30fe14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114"
    family = "Mirai"
    file_name = "0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:22:34"
  condition:
    hash.sha256(0, filesize) == "0d30fe148aaefee8fa1a64573c2879a68d932cf6863ecceafd4718fb7357f114"
}

rule MalwareBazaar_unknown_042_4f15bb6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4"
    family = "unknown"
    file_name = "4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:22:29"
  condition:
    hash.sha256(0, filesize) == "4f15bb6fceb386aaf35fc08883c3d32b36fbfe06748cdbd0c117e201d020d8d4"
}

rule MalwareBazaar_unknown_043_abdb1c9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95"
    family = "unknown"
    file_name = "abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:14"
  condition:
    hash.sha256(0, filesize) == "abdb1c9eb36573ef41a96dfb7cf39697233ac356ac3a83afd0491a0c3bfece95"
}

rule MalwareBazaar_unknown_044_8d45ff21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00"
    family = "unknown"
    file_name = "8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:10"
  condition:
    hash.sha256(0, filesize) == "8d45ff2145bf1cf42b9fc8beb9fa9037900260e54e8662c74b0de9b0f13afa00"
}

rule MalwareBazaar_unknown_045_11a1b08d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769"
    family = "unknown"
    file_name = "11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:04"
  condition:
    hash.sha256(0, filesize) == "11a1b08d82af8a284492a553f75f90c0c7b734df2b6195f8e03cced62f3d5769"
}

rule MalwareBazaar_unknown_046_271cba68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8"
    family = "unknown"
    file_name = "271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:21:00"
  condition:
    hash.sha256(0, filesize) == "271cba68657a9f19e947cdad86849b8b5d8c51b17b55ff00ff33aee43488d3c8"
}

rule MalwareBazaar_Mirai_047_2a86691e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0"
    family = "Mirai"
    file_name = "2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:20:55"
  condition:
    hash.sha256(0, filesize) == "2a86691e5c8b2dc666a7f4532cfe2b6f505deae38234568eaa97688212b58dc0"
}

rule MalwareBazaar_unknown_048_dad7b1af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0"
    family = "unknown"
    file_name = "dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0.exe"
    file_type = "exe"
    first_seen = "2026-12-18 02:17:37"
  condition:
    hash.sha256(0, filesize) == "dad7b1af7d785051d13b4e10dd995a075eeae9da93a1040243fc2af8f9198ec0"
}

rule MalwareBazaar_Mirai_049_89b68c55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd"
    family = "Mirai"
    file_name = "89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:17:29"
  condition:
    hash.sha256(0, filesize) == "89b68c5516cc9b48e97f0b47fcf21a835211b9ac691c21e6bd8a2d0397b8b4cd"
}

rule MalwareBazaar_unknown_050_0d18fbdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780"
    family = "unknown"
    file_name = "0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:17:25"
  condition:
    hash.sha256(0, filesize) == "0d18fbdd41703ae6d09b9a54aa9cd47c85fc8fcee905a1eee3555c4c2a28b780"
}

rule MalwareBazaar_unknown_051_9126ee1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75"
    family = "unknown"
    file_name = "9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:15:49"
  condition:
    hash.sha256(0, filesize) == "9126ee1c709fd7eba6216b8d57f92b7a17d106ea2bb39bd36a52364e77ab0b75"
}

rule MalwareBazaar_unknown_052_a4df094b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d"
    family = "unknown"
    file_name = "a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:10:59"
  condition:
    hash.sha256(0, filesize) == "a4df094b1fc7ed48d35d147961418f6bcc76c26291958d9d87a911638be56d9d"
}

rule MalwareBazaar_unknown_053_6e772faf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76"
    family = "unknown"
    file_name = "6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:10:54"
  condition:
    hash.sha256(0, filesize) == "6e772faff7137429ad5e7b3006923fc8d92e28c8f0e857acfc34f277873f2e76"
}

rule MalwareBazaar_unknown_054_735c2038
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a"
    family = "unknown"
    file_name = "735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:10:50"
  condition:
    hash.sha256(0, filesize) == "735c203800be6e059137f6ea91662fdb4160c2c3f2f14f4b26def4830850715a"
}

rule MalwareBazaar_unknown_055_f2d0305a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f"
    family = "unknown"
    file_name = "f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:08:21"
  condition:
    hash.sha256(0, filesize) == "f2d0305a7dbe56dc9aed3cc3da52d0293345a7651f5dacf34f159d1953f88b2f"
}

rule MalwareBazaar_unknown_056_d915bf3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac"
    family = "unknown"
    file_name = "d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:07:21"
  condition:
    hash.sha256(0, filesize) == "d915bf3b2ef9e47ffa3e732566bda56201bce72755b51270c159561e2040f0ac"
}

rule MalwareBazaar_unknown_057_bf1fa16e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47"
    family = "unknown"
    file_name = "bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:07:17"
  condition:
    hash.sha256(0, filesize) == "bf1fa16e61b4e8c154429dcd8b660fe479f0e37247a83f36389a17209e738f47"
}

rule MalwareBazaar_unknown_058_f0b2ff29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f"
    family = "unknown"
    file_name = "f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:05:55"
  condition:
    hash.sha256(0, filesize) == "f0b2ff29f5f7172cf0e8ca4bf0e9fe95cd64e1ea212d707aa8742eebbb1b5f5f"
}

rule MalwareBazaar_unknown_059_5dda85b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a"
    family = "unknown"
    file_name = "5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:05:51"
  condition:
    hash.sha256(0, filesize) == "5dda85b54ee4258f2f6a8b96a22c679ad5c569a06d89be294744a64261bcba9a"
}

rule MalwareBazaar_unknown_060_2b3da2d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b"
    family = "unknown"
    file_name = "2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b.elf"
    file_type = "elf"
    first_seen = "2026-12-18 02:02:15"
  condition:
    hash.sha256(0, filesize) == "2b3da2d173a51a20741d7ee1d6f433bb0be80ef0430daebf0816173c3e743a9b"
}

rule MalwareBazaar_unknown_061_e16876cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e16876cddfc3fd2d45492f81ebcfce41971b3a34e69518c9d68015a5ddb45179"
    family = "unknown"
    file_name = "vqwlksdne.sh"
    file_type = "sh"
    first_seen = "2026-12-18 02:00:07"
  condition:
    hash.sha256(0, filesize) == "e16876cddfc3fd2d45492f81ebcfce41971b3a34e69518c9d68015a5ddb45179"
}

rule MalwareBazaar_Mirai_062_efaa6b39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a"
    family = "Mirai"
    file_name = "t8"
    file_type = "elf"
    first_seen = "2026-12-18 02:00:04"
  condition:
    hash.sha256(0, filesize) == "efaa6b39b0d705ba1c4f6d263bdb0ee19e47c02aa55c4a320c26ec2d81edbb4a"
}

rule MalwareBazaar_Prometei_063_1445c326
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1445c326568bd447c333f6917ead9aa31862a0bc95c1a859437b04e657af2a23"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:57:07"
  condition:
    hash.sha256(0, filesize) == "1445c326568bd447c333f6917ead9aa31862a0bc95c1a859437b04e657af2a23"
}

rule MalwareBazaar_Mirai_064_23302800
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-18 01:57:04"
  condition:
    hash.sha256(0, filesize) == "2330280069fc5ea47c0149cd53db47e55e6d1a310a0e5c53ce513f5f643b2d55"
}

rule MalwareBazaar_Prometei_065_68ebbd13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68ebbd139eaf7c2fe3f1067320b284634da0589c5632389e2299174545bf7af4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:55:05"
  condition:
    hash.sha256(0, filesize) == "68ebbd139eaf7c2fe3f1067320b284634da0589c5632389e2299174545bf7af4"
}

rule MalwareBazaar_Mirai_066_26da36ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8"
    family = "Mirai"
    file_name = "zaturax86"
    file_type = "elf"
    first_seen = "2026-12-18 01:54:04"
  condition:
    hash.sha256(0, filesize) == "26da36ce357e43c33a1c88735393e0f5f89f2d1231757d5cabc3a08bdf25fbd8"
}

rule MalwareBazaar_Mirai_067_85fc5232
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b"
    family = "Mirai"
    file_name = "85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b"
    file_type = "elf"
    first_seen = "2026-12-18 01:53:12"
  condition:
    hash.sha256(0, filesize) == "85fc52322a9e0c8ae0869331031896328bb8cc8ef461c7093159249f9c21ad5b"
}

rule MalwareBazaar_unknown_068_cd45b059
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2"
    family = "unknown"
    file_name = "cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2"
    file_type = "gz"
    first_seen = "2026-12-18 01:48:31"
  condition:
    hash.sha256(0, filesize) == "cd45b059da6de6529da8d8a373fff27e1179967bbe80f7f7ecc9527cef35f8a2"
}

rule MalwareBazaar_Mirai_069_5955fdd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5955fdd9fdd4c8db536b8a62a641325e23d2dc47868283fe39990dbb5a145470"
    family = "Mirai"
    file_name = "zaturaarm7"
    file_type = "elf"
    first_seen = "2026-12-18 01:48:04"
  condition:
    hash.sha256(0, filesize) == "5955fdd9fdd4c8db536b8a62a641325e23d2dc47868283fe39990dbb5a145470"
}

rule MalwareBazaar_Mirai_070_6d498747
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d49874710ef4cbed5cce22c2e74887d786f02a2feeebe58eb48373ea123a96f"
    family = "Mirai"
    file_name = "arm64"
    file_type = "elf"
    first_seen = "2026-12-18 01:47:06"
  condition:
    hash.sha256(0, filesize) == "6d49874710ef4cbed5cce22c2e74887d786f02a2feeebe58eb48373ea123a96f"
}

rule MalwareBazaar_Mirai_071_bb240264
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb24026432f80e8e4656536ba9501a89942c96f78257d2001419cd91c47dfece"
    family = "Mirai"
    file_name = "t7"
    file_type = "elf"
    first_seen = "2026-12-18 01:47:04"
  condition:
    hash.sha256(0, filesize) == "bb24026432f80e8e4656536ba9501a89942c96f78257d2001419cd91c47dfece"
}

rule MalwareBazaar_Mirai_072_4070a2ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4070a2ec18a8b5fda3c015945c1bbf2528580d8f7362a1eb5659a3ae9a3321bb"
    family = "Mirai"
    file_name = "zaturaarm"
    file_type = "elf"
    first_seen = "2026-12-18 01:44:03"
  condition:
    hash.sha256(0, filesize) == "4070a2ec18a8b5fda3c015945c1bbf2528580d8f7362a1eb5659a3ae9a3321bb"
}

rule MalwareBazaar_Mirai_073_5d293dde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d293dde6e9cfdb7182caf372c8c81d30d549849b289f6d131073141c7ed5b08"
    family = "Mirai"
    file_name = "s390x"
    file_type = "elf"
    first_seen = "2026-12-18 01:42:07"
  condition:
    hash.sha256(0, filesize) == "5d293dde6e9cfdb7182caf372c8c81d30d549849b289f6d131073141c7ed5b08"
}

rule MalwareBazaar_Mirai_074_ee14222d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee14222d0ecfbf5a6c321aa345ddd091a83ea4d402044c04b57c10736ca9d4c2"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-18 01:42:04"
  condition:
    hash.sha256(0, filesize) == "ee14222d0ecfbf5a6c321aa345ddd091a83ea4d402044c04b57c10736ca9d4c2"
}

rule MalwareBazaar_Prometei_075_f7ef18e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7ef18e666f8d18585854b2bf5643bca886f20d0e4f4f2b630f4339e6db64e44"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:41:04"
  condition:
    hash.sha256(0, filesize) == "f7ef18e666f8d18585854b2bf5643bca886f20d0e4f4f2b630f4339e6db64e44"
}

rule MalwareBazaar_Mirai_076_643b8011
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "643b8011d3b45e05b8f2ce94e096aa3a2739b122d1080ace0d0285061b7affe6"
    family = "Mirai"
    file_name = "zaturaspc"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:11"
  condition:
    hash.sha256(0, filesize) == "643b8011d3b45e05b8f2ce94e096aa3a2739b122d1080ace0d0285061b7affe6"
}

rule MalwareBazaar_Mirai_077_03f9567f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03f9567f561963ec34f107968913734e4f70e73a6ce5048369c2aa7376d43063"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:08"
  condition:
    hash.sha256(0, filesize) == "03f9567f561963ec34f107968913734e4f70e73a6ce5048369c2aa7376d43063"
}

rule MalwareBazaar_Mirai_078_d106dc23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d106dc231a91f98c96b9131a5dd8a2b0f3fb83db9f6dee6bb09280b72ca18170"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:06"
  condition:
    hash.sha256(0, filesize) == "d106dc231a91f98c96b9131a5dd8a2b0f3fb83db9f6dee6bb09280b72ca18170"
}

rule MalwareBazaar_Mirai_079_0fe79d6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fe79d6f68d8ed14b7b8a6a0bc77934633af424e61d49fb3c7a0b81d4354fe02"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-18 01:38:03"
  condition:
    hash.sha256(0, filesize) == "0fe79d6f68d8ed14b7b8a6a0bc77934633af424e61d49fb3c7a0b81d4354fe02"
}

rule MalwareBazaar_Mirai_080_820193f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "820193f5f532b5959d011a599bbeef24681bcd786d119752171f2645bb47e7ac"
    family = "Mirai"
    file_name = "riscv32"
    file_type = "elf"
    first_seen = "2026-12-18 01:35:10"
  condition:
    hash.sha256(0, filesize) == "820193f5f532b5959d011a599bbeef24681bcd786d119752171f2645bb47e7ac"
}

rule MalwareBazaar_Prometei_081_1aa6ee52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1aa6ee529b234731ffadcab58f73a3ea88ec2567b3c705193ef2c87cc9ccd40e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:35:08"
  condition:
    hash.sha256(0, filesize) == "1aa6ee529b234731ffadcab58f73a3ea88ec2567b3c705193ef2c87cc9ccd40e"
}

rule MalwareBazaar_Mirai_082_34d73a10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34d73a10fd8f33f4171861e54d5de68e0f86a57180a43953803c04eff887fbc3"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-18 01:35:05"
  condition:
    hash.sha256(0, filesize) == "34d73a10fd8f33f4171861e54d5de68e0f86a57180a43953803c04eff887fbc3"
}

rule MalwareBazaar_Prometei_083_62941eae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62941eae5c8cec9687c7a0a0654d001bf0f0e2c23929f222dce6f3312a32677b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:34:04"
  condition:
    hash.sha256(0, filesize) == "62941eae5c8cec9687c7a0a0654d001bf0f0e2c23929f222dce6f3312a32677b"
}

rule MalwareBazaar_Mirai_084_4c649649
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c649649ab9a1df2a60050db19ba01bf2556d63f28f442a3abb6099423dc2a23"
    family = "Mirai"
    file_name = "riscv64"
    file_type = "elf"
    first_seen = "2026-12-18 01:33:03"
  condition:
    hash.sha256(0, filesize) == "4c649649ab9a1df2a60050db19ba01bf2556d63f28f442a3abb6099423dc2a23"
}

rule MalwareBazaar_Mirai_085_4650d28c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4650d28c54200725a0d601a5e25e46d2baeecfbf29f5c56580dc70313cd391ca"
    family = "Mirai"
    file_name = "zaturaarm5"
    file_type = "elf"
    first_seen = "2026-12-18 01:31:06"
  condition:
    hash.sha256(0, filesize) == "4650d28c54200725a0d601a5e25e46d2baeecfbf29f5c56580dc70313cd391ca"
}

rule MalwareBazaar_Mirai_086_169707ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "169707ad34ed9d29b50f7196fed6f27d64744ab7a457e1c11a6af6baa2bbf7c8"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-18 01:31:04"
  condition:
    hash.sha256(0, filesize) == "169707ad34ed9d29b50f7196fed6f27d64744ab7a457e1c11a6af6baa2bbf7c8"
}

rule MalwareBazaar_Mirai_087_c6ece9ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6ece9ad47081aaa5fb580c3ea0ba40c965a0cbc245393b01f02091c77a9c2f7"
    family = "Mirai"
    file_name = "leap.sh"
    file_type = "sh"
    first_seen = "2026-12-18 01:29:12"
  condition:
    hash.sha256(0, filesize) == "c6ece9ad47081aaa5fb580c3ea0ba40c965a0cbc245393b01f02091c77a9c2f7"
}

rule MalwareBazaar_Prometei_088_3c9d9c1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c9d9c1c6d309918f4558a94041c5b18d951d03171aa85b4967d45c92e4e0cdb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:29:09"
  condition:
    hash.sha256(0, filesize) == "3c9d9c1c6d309918f4558a94041c5b18d951d03171aa85b4967d45c92e4e0cdb"
}

rule MalwareBazaar_Prometei_089_e416933c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:29:07"
  condition:
    hash.sha256(0, filesize) == "e416933c860c3958816ee0dcb82c6df63eb21099b5983ee93ba91d327e28930a"
}

rule MalwareBazaar_Mirai_090_501459ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "501459efff9f999dfbfc9e126f479d18c5e0ae916ccb7154693ecdfa5f84aa86"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-18 01:29:04"
  condition:
    hash.sha256(0, filesize) == "501459efff9f999dfbfc9e126f479d18c5e0ae916ccb7154693ecdfa5f84aa86"
}

rule MalwareBazaar_Mirai_091_e4b0e9a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4b0e9a68aedc3e60cd8d457ef86510661bd9a66d7bf8481f185dc5cf1a7ac02"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-18 01:27:05"
  condition:
    hash.sha256(0, filesize) == "e4b0e9a68aedc3e60cd8d457ef86510661bd9a66d7bf8481f185dc5cf1a7ac02"
}

rule MalwareBazaar_Mirai_092_619596f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "619596f57a5b79b42f21a44692a5db4910d6d3708691285daa94ed6c77ef9b6a"
    family = "Mirai"
    file_name = "mips64el"
    file_type = "elf"
    first_seen = "2026-12-18 01:26:07"
  condition:
    hash.sha256(0, filesize) == "619596f57a5b79b42f21a44692a5db4910d6d3708691285daa94ed6c77ef9b6a"
}

rule MalwareBazaar_Prometei_093_97e8732d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97e8732d2c98d437b1bd86a83961bbc55cf808f0bdd480c9a3ff63491fc5d4ce"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:26:04"
  condition:
    hash.sha256(0, filesize) == "97e8732d2c98d437b1bd86a83961bbc55cf808f0bdd480c9a3ff63491fc5d4ce"
}

rule MalwareBazaar_Mirai_094_51ee45e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51ee45e2ff5753c9a5edb08f53cd26c2dccd71252f545ae19df06a49fc8e0dde"
    family = "Mirai"
    file_name = "51ee45e2ff5753c9.bin"
    file_type = "elf"
    first_seen = "2026-12-18 01:25:02"
  condition:
    hash.sha256(0, filesize) == "51ee45e2ff5753c9a5edb08f53cd26c2dccd71252f545ae19df06a49fc8e0dde"
}

rule MalwareBazaar_Mirai_095_68f93551
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68f935517a60ffa555ddff927411670d223393c884aff285ce8e828fe27ab366"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-18 01:24:07"
  condition:
    hash.sha256(0, filesize) == "68f935517a60ffa555ddff927411670d223393c884aff285ce8e828fe27ab366"
}

rule MalwareBazaar_unknown_096_c63cdba9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99"
    family = "unknown"
    file_name = "c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99"
    file_type = "gz"
    first_seen = "2026-12-18 01:23:32"
  condition:
    hash.sha256(0, filesize) == "c63cdba9751608d5906b4e68bea0eca0ae19613b4a5bc545cc4a006966796b99"
}

rule MalwareBazaar_Mirai_097_f88741fa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f88741fa32650f623c848cb93310fe70cf8707b4be3bb5e83dbb68d1ac9cb17f"
    family = "Mirai"
    file_name = "zaturaarm6"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:12"
  condition:
    hash.sha256(0, filesize) == "f88741fa32650f623c848cb93310fe70cf8707b4be3bb5e83dbb68d1ac9cb17f"
}

rule MalwareBazaar_Mirai_098_363b6a8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "363b6a8a2dfba1b1c122c50a9e10e37dadca43554eb0a0b6685453fb26b19d1f"
    family = "Mirai"
    file_name = "zaturam68k"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:09"
  condition:
    hash.sha256(0, filesize) == "363b6a8a2dfba1b1c122c50a9e10e37dadca43554eb0a0b6685453fb26b19d1f"
}

rule MalwareBazaar_Mirai_099_9791a338
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9791a338ccd5ac9b4808c08232a496dcdd86356745e82bcf8360d932b7228cde"
    family = "Mirai"
    file_name = "zaturampsl"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:07"
  condition:
    hash.sha256(0, filesize) == "9791a338ccd5ac9b4808c08232a496dcdd86356745e82bcf8360d932b7228cde"
}

rule MalwareBazaar_Prometei_100_b8a539af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8a539aff1eddf90a83d8b49774685b3a55d429400a8907f9c0edd2f65c1e6fa"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-18 01:23:05"
  condition:
    hash.sha256(0, filesize) == "b8a539aff1eddf90a83d8b49774685b3a55d429400a8907f9c0edd2f65c1e6fa"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
