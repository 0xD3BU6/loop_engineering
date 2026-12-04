# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-04

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 670 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 670 |
| Unique family labels | 9 |
| Unique file types | 10 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 69 |
| Mirai | 11 |
| Prometei | 10 |
| WARDENStealer | 3 |
| njrat | 2 |
| VenomRAT | 2 |
| ConnectWise | 1 |
| MeshAgent | 1 |
| SnappyClient | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 33 |
| exe | 25 |
| macho | 24 |
| zip | 9 |
| msi | 2 |
| apk | 2 |
| dll | 2 |
| lnk | 1 |
| bat | 1 |
| sh | 1 |

## Per-Sample Analysis

### Sample 1: `5ccd22b32b8cd570`

| Field | Value |
|---|---|
| SHA-256 | `5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8` |
| Family label | `Mirai` |
| File name | `5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8` |
| File type | `elf` |
| First seen | `2026-12-04 01:08:38` |
| Reporter | `spydisec` |
| Tags | `elf, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `15495c02d017dbf0c100660fa8efaaaf` |
| SHA-1 | `a330ff4aa2af79d7ac950435cacfce9c01bbe91a` |
| SHA-256 | `5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8` |
| SHA3-384 | `21490c6effb41e4cc439a0b5bdc8d78dc7aca473a4fcdd848ba5aa8b1065f3947b3bd96b475cf37c210cf1c95f6242e0` |
| TLSH | `T18241F01E2F801F37DDA6CC36458A275139CC842BB16A63956234E964BD3FA05E3D38A8` |
| SSDEEP | `24:uY23H/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLCdU:kff2MpnuDW3l6df9HOScTLmPkOTlFSXk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_001_5ccd22b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8"
    family = "Mirai"
    file_name = "5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8"
    file_type = "elf"
    first_seen = "2026-12-04 01:08:38"
  condition:
    hash.sha256(0, filesize) == "5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8"
}
```

### Sample 2: `80793e3e79124173`

| Field | Value |
|---|---|
| SHA-256 | `80793e3e791241736a01e5e607b10ac5b3260d529bf96f11269dd3c2b6ea5241` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 01:06:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6d2bd5b09aba9f109ef7b3c68cb4d54` |
| SHA-1 | `4db391ffa139ace00c7ecb6aef8c2bc7f6ba88b7` |
| SHA-256 | `80793e3e791241736a01e5e607b10ac5b3260d529bf96f11269dd3c2b6ea5241` |
| SHA3-384 | `5653683fd360cf050fae5c50d31c9450b95e5aab6d67a0a011668d26d873f13791a2eaa4e3e5a61e34e14542e424b2f5` |
| TLSH | `T1DE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcST:SDjxB4m5n8XlaPWi+d+a4TjxQP4p` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_002_80793e3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80793e3e791241736a01e5e607b10ac5b3260d529bf96f11269dd3c2b6ea5241"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 01:06:03"
  condition:
    hash.sha256(0, filesize) == "80793e3e791241736a01e5e607b10ac5b3260d529bf96f11269dd3c2b6ea5241"
}
```

### Sample 3: `4c5ee2ea8c449438`

| Field | Value |
|---|---|
| SHA-256 | `4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9` |
| Family label | `ConnectWise` |
| File name | `4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9.msi` |
| File type | `msi` |
| First seen | `2026-12-04 00:57:40` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad7b308b482e0d2a520e5167f04b1f8a` |
| SHA-1 | `068e20ba3b80271551f2c3375685096d6ba4d6a2` |
| SHA-256 | `4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9` |
| SHA3-384 | `f5cdbf1a08b5c2dfea9c9a07afe75bd19f6cba1931f75a6816183c3ac039bd4b7c96f92b2a4cd88769be25093c9139b1` |
| TLSH | `T17AA6232027F99129F1FA0739EE3992B529767D149B23C06F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:iMOo/K6Sdr3tBiCFKpj10PMOo/K6Sdr3t+MOo/K6Sdr3ttMOo/K6Sdr3t:iyK6c/1K70PyK6cUyK6cDyK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_003_4c5ee2ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9"
    family = "ConnectWise"
    file_name = "4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9.msi"
    file_type = "msi"
    first_seen = "2026-12-04 00:57:40"
  condition:
    hash.sha256(0, filesize) == "4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9"
}
```

### Sample 4: `fe4a89e3c0bea193`

| Field | Value |
|---|---|
| SHA-256 | `fe4a89e3c0bea1936be0366d4f36668b05fcebb8eb0dd29e724021b5dad716bc` |
| Family label | `unknown` |
| File name | `atomic.arm5` |
| File type | `elf` |
| First seen | `2026-12-04 00:57:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d0502527ccede6f96c99cfddfb4913f` |
| SHA-1 | `fce8b62a01ba456ccb048c42143cfa4f0f933e56` |
| SHA-256 | `fe4a89e3c0bea1936be0366d4f36668b05fcebb8eb0dd29e724021b5dad716bc` |
| SHA3-384 | `7483c73c0edb3a5acc056f0215483d09a7c0c033db72b8dff230341b9a1122d635bc169976a2a221ebce8cb5baad6d2b` |
| TLSH | `T1F07307E6EE82CD41C4D934FBE92E81D83383076CC3ED35069E15AB2565DF8994E3EA44` |
| SSDEEP | `1536:erNDS1xnajJazAxz1mmKzEwzRZochg+ppmw3AQ5NwoqyUo+dLY7df:2wxajsUfmcwHg+uw3nNwndU71` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_fe4a89e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe4a89e3c0bea1936be0366d4f36668b05fcebb8eb0dd29e724021b5dad716bc"
    family = "unknown"
    file_name = "atomic.arm5"
    file_type = "elf"
    first_seen = "2026-12-04 00:57:17"
  condition:
    hash.sha256(0, filesize) == "fe4a89e3c0bea1936be0366d4f36668b05fcebb8eb0dd29e724021b5dad716bc"
}
```

### Sample 5: `96ba0b7073ce3914`

| Field | Value |
|---|---|
| SHA-256 | `96ba0b7073ce391403bb91a665d7a3dfb42fdfc99c7c7bb63793026798616103` |
| Family label | `unknown` |
| File name | `atomic.arm5` |
| File type | `elf` |
| First seen | `2026-12-04 00:57:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f37a4cceb90a6afee2d15a3139fba89` |
| SHA-1 | `3bac2a409c69e3e3f3e6cc15f3bf29c341ee68f6` |
| SHA-256 | `96ba0b7073ce391403bb91a665d7a3dfb42fdfc99c7c7bb63793026798616103` |
| SHA3-384 | `e433b0f77562a0f4ae19e6932ecff3469a1646d3c960aeaa99a1f16434aaf54b9d001a7ca799455ffb8d57b5d1daec3b` |
| TLSH | `T15B03E0869296DCD1C1904D7454FD634F799F92E8B0A5B66931CC0E91AFC30B22BB4DC6` |
| SSDEEP | `768:kQkyjSmji8wQMObpsO7y6DcjumBWJw996g0k3X3Ufv:bnjbizY+HoJwX6gx4v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_96ba0b70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96ba0b7073ce391403bb91a665d7a3dfb42fdfc99c7c7bb63793026798616103"
    family = "unknown"
    file_name = "atomic.arm5"
    file_type = "elf"
    first_seen = "2026-12-04 00:57:04"
  condition:
    hash.sha256(0, filesize) == "96ba0b7073ce391403bb91a665d7a3dfb42fdfc99c7c7bb63793026798616103"
}
```

### Sample 6: `eb3d53676ffb09ca`

| Field | Value |
|---|---|
| SHA-256 | `eb3d53676ffb09ca6e191658fcdb330bb0767ddac560f324007e1ef6a49f595f` |
| Family label | `unknown` |
| File name | `atomic.aarch64` |
| File type | `elf` |
| First seen | `2026-12-04 00:52:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e98702f6be5dd80ea02da8c2802aab81` |
| SHA-1 | `391aaf0d45194b971867d284b64212ed10e86f81` |
| SHA-256 | `eb3d53676ffb09ca6e191658fcdb330bb0767ddac560f324007e1ef6a49f595f` |
| SHA3-384 | `93ee32d4c299819ee5c0acfa092e448a715a33276331e7597001ad234d8af7473767fd411d9c12d004dfff9599f45def` |
| TLSH | `T113739D84DC2CBD77CAC9E0BF0D850D103267BCF42528E7460621264FDDA6A646FE5BE6` |
| SSDEEP | `1536:/TrN+w6mVgCKwcuiIKiLqBZsjjZJj3nZA7U3cQUDvw8h7n8q:P4zcF3LqPu9A7WDooe78` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_eb3d5367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb3d53676ffb09ca6e191658fcdb330bb0767ddac560f324007e1ef6a49f595f"
    family = "unknown"
    file_name = "atomic.aarch64"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:19"
  condition:
    hash.sha256(0, filesize) == "eb3d53676ffb09ca6e191658fcdb330bb0767ddac560f324007e1ef6a49f595f"
}
```

### Sample 7: `9906ff1eabfff63c`

| Field | Value |
|---|---|
| SHA-256 | `9906ff1eabfff63cd231d6319ee03b1765a5da6c98296a12319755720c4f0bf6` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:52:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `55d196ea15a7a32331bc8796d156b581` |
| SHA-1 | `ae6d21c3e3b53f8856d70e1f392aaca35c6f0398` |
| SHA-256 | `9906ff1eabfff63cd231d6319ee03b1765a5da6c98296a12319755720c4f0bf6` |
| SHA3-384 | `1899126ac35117e8fe600391d0f8b28e9b566408cc57b3e0ee598301d6a576707b3ac218e8c0445522fd623ee135ec99` |
| TLSH | `T1D7556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSN:SDjxB4m5n8XlaPWi+d+a4TjxQP4r` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_007_9906ff1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9906ff1eabfff63cd231d6319ee03b1765a5da6c98296a12319755720c4f0bf6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:09"
  condition:
    hash.sha256(0, filesize) == "9906ff1eabfff63cd231d6319ee03b1765a5da6c98296a12319755720c4f0bf6"
}
```

### Sample 8: `9cc1e2cacd50f2c6`

| Field | Value |
|---|---|
| SHA-256 | `9cc1e2cacd50f2c66baed716fe4c6f7dab88fe2827970c1872f9ea732be2845c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:52:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47296d3de10d7c065c61095d079d4fe0` |
| SHA-1 | `e53836ad85fe3639bbbbbc64fb495c920e07b15f` |
| SHA-256 | `9cc1e2cacd50f2c66baed716fe4c6f7dab88fe2827970c1872f9ea732be2845c` |
| SHA3-384 | `8dd807c9a5aefe23016e535c5bac6eab9b56781e7f3c84ec3bd4fa7356e8bf58d40465d723b66e320e855c282e674772` |
| TLSH | `T1C2556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSl:SDjxB4m5n8XlaPWi+d+a4TjxQP4/` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_008_9cc1e2ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cc1e2cacd50f2c66baed716fe4c6f7dab88fe2827970c1872f9ea732be2845c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:06"
  condition:
    hash.sha256(0, filesize) == "9cc1e2cacd50f2c66baed716fe4c6f7dab88fe2827970c1872f9ea732be2845c"
}
```

### Sample 9: `2362c3fdbfd871e4`

| Field | Value |
|---|---|
| SHA-256 | `2362c3fdbfd871e40696d0acff88fe940f2b9f871685349be91f59adc4cbfce8` |
| Family label | `unknown` |
| File name | `atomic.aarch64` |
| File type | `elf` |
| First seen | `2026-12-04 00:52:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d6c615e832df4a7a4fd6457026c9594` |
| SHA-1 | `9137dd5ad8d4715cca49af3522f07ce3990c4eb0` |
| SHA-256 | `2362c3fdbfd871e40696d0acff88fe940f2b9f871685349be91f59adc4cbfce8` |
| SHA3-384 | `205cc546f67148f79989352c88f70f92b63343fd15f12173f224a937af9fb12617617f704114ee657a3fdaa774cbe4cb` |
| TLSH | `T1271302B1A902463DC286FE765CF7DF507BD069BDB48EFA304C027704A6CCD85780A656` |
| SSDEEP | `768:akt/IM6YFDJTIEna892KjqV5h/5V3Ya5rDaTHzCW3wjA/K+Q7r2lBl7MnVzzf1N6:agjnhna8zmN/jYa5fEWW36N+Qn2lBWfi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_2362c3fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2362c3fdbfd871e40696d0acff88fe940f2b9f871685349be91f59adc4cbfce8"
    family = "unknown"
    file_name = "atomic.aarch64"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:03"
  condition:
    hash.sha256(0, filesize) == "2362c3fdbfd871e40696d0acff88fe940f2b9f871685349be91f59adc4cbfce8"
}
```

### Sample 10: `8d8183c5b4a9745e`

| Field | Value |
|---|---|
| SHA-256 | `8d8183c5b4a9745e5656dfb54a8d6f5e5bdd407ef0068be9b3f6f9b525ec83ff` |
| Family label | `unknown` |
| File name | `atomic.x86` |
| File type | `elf` |
| First seen | `2026-12-04 00:45:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10d4620272a234106322cd79a91d3484` |
| SHA-1 | `b7e2ce0c2bda244d1183a3cefab781dea78607c2` |
| SHA-256 | `8d8183c5b4a9745e5656dfb54a8d6f5e5bdd407ef0068be9b3f6f9b525ec83ff` |
| SHA3-384 | `13a94c7f477caed97c0bfd7e8c944836b66e17833f616b5e3defac94c2207c415f9ecf964fd7ede8b7ee145c4eacb77d` |
| TLSH | `T18B637C01FAD6C3F0F847587200ABE326AB354D191760CADBEBD0BE71E9F1A514A9716C` |
| TELFHASH | `t1b80102a7d7934ecc73f487125396046dc5f85626301a6886d84e9f33ee1ba37d82d523` |
| SSDEEP | `1536:prN75XADJY8om8G433+M7/GtykaVkyObw:NJ5QDJWL7uyxO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_8d8183c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d8183c5b4a9745e5656dfb54a8d6f5e5bdd407ef0068be9b3f6f9b525ec83ff"
    family = "unknown"
    file_name = "atomic.x86"
    file_type = "elf"
    first_seen = "2026-12-04 00:45:23"
  condition:
    hash.sha256(0, filesize) == "8d8183c5b4a9745e5656dfb54a8d6f5e5bdd407ef0068be9b3f6f9b525ec83ff"
}
```

### Sample 11: `87c441399f7c69e9`

| Field | Value |
|---|---|
| SHA-256 | `87c441399f7c69e9d9076e3f11298adbdbb67cf70e90567a28fbcb485280de18` |
| Family label | `unknown` |
| File name | `atomic.x86` |
| File type | `elf` |
| First seen | `2026-12-04 00:45:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d6e11204fd6e0c2dca6514bbeb4a774a` |
| SHA-1 | `9cc027f7756cbc392c23ee6595be42911928044d` |
| SHA-256 | `87c441399f7c69e9d9076e3f11298adbdbb67cf70e90567a28fbcb485280de18` |
| SHA3-384 | `558d9396c6dafa21f5efb96bd749d1c0a2ec36ea71c491c2aa4f8a1e0f20191313d54d388a099696ac3dd70e57e2b766` |
| TLSH | `T17303F144D1939707D9F5E13D2A0DB6641EC1A60CA48318C6ED3D30DFE362E6ADDAC476` |
| SSDEEP | `768:3MZ0v8Eap8V9sHoyUH3QzyTV3Dlh6tq3k9jupF/0yao3n+Pq6fEiUHkinbcuyD7f:cWWuV2H4H3QzAJUtIk9uD/0yag+POHva` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_87c44139
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87c441399f7c69e9d9076e3f11298adbdbb67cf70e90567a28fbcb485280de18"
    family = "unknown"
    file_name = "atomic.x86"
    file_type = "elf"
    first_seen = "2026-12-04 00:45:04"
  condition:
    hash.sha256(0, filesize) == "87c441399f7c69e9d9076e3f11298adbdbb67cf70e90567a28fbcb485280de18"
}
```

### Sample 12: `631f8b349e51c7d2`

| Field | Value |
|---|---|
| SHA-256 | `631f8b349e51c7d2b4cf657b1e175c1c3d520611c1000cbafa2bc766a3385a2a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:43:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d6c240d0f24541b31f2d910c2f1399ac` |
| SHA-1 | `f53e4b2f8e3fac2c8133f772c730c4eaacd91acb` |
| SHA-256 | `631f8b349e51c7d2b4cf657b1e175c1c3d520611c1000cbafa2bc766a3385a2a` |
| SHA3-384 | `dd67aa1cb0f6f25772867004a1dc45b6bf29c7a6dd5da43871b759dd7d2e52836f75a68ea008cdc01894d78f68c6ce1d` |
| TLSH | `T107556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSB:SDjxB4m5n8XlaPWi+d+a4TjxQP4b` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_012_631f8b34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "631f8b349e51c7d2b4cf657b1e175c1c3d520611c1000cbafa2bc766a3385a2a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:43:04"
  condition:
    hash.sha256(0, filesize) == "631f8b349e51c7d2b4cf657b1e175c1c3d520611c1000cbafa2bc766a3385a2a"
}
```

### Sample 13: `9d6907dd7d8dfb0f`

| Field | Value |
|---|---|
| SHA-256 | `9d6907dd7d8dfb0fd92714904018fce3270e94e18476a52e4a64dbd0081cd6cb` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:42:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19a8d479dcf340bfac6a4d1e2cbb90ca` |
| SHA-1 | `845d9842dfd9882dd65d0b65f2df6673377803bf` |
| SHA-256 | `9d6907dd7d8dfb0fd92714904018fce3270e94e18476a52e4a64dbd0081cd6cb` |
| SHA3-384 | `a685c6992852befc041a227c84d07a6024958465c2764694c78cfa89acc0c204aedac2e59b3a34aa9a9e0c0d9f3a1eae` |
| TLSH | `T1A8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSt:SDjxB4m5n8XlaPWi+d+a4TjxQP4j` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_013_9d6907dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d6907dd7d8dfb0fd92714904018fce3270e94e18476a52e4a64dbd0081cd6cb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:42:04"
  condition:
    hash.sha256(0, filesize) == "9d6907dd7d8dfb0fd92714904018fce3270e94e18476a52e4a64dbd0081cd6cb"
}
```

### Sample 14: `77aa11e2c33a6331`

| Field | Value |
|---|---|
| SHA-256 | `77aa11e2c33a63319b9707422bb3f4d0629df7cac0bc7b0edb358c49d0af8fca` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:36:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bbc863df14a61118757b2abb03923fa9` |
| SHA-1 | `bc447f03e01911a7f205ecd3a97ad53fad81e6e8` |
| SHA-256 | `77aa11e2c33a63319b9707422bb3f4d0629df7cac0bc7b0edb358c49d0af8fca` |
| SHA3-384 | `5178a5c80edbf7dda7c69abf7cf53ad94f55b03f17ed96bdacf248ab389cfc24258e28b575247c6ddd15c61e5e1fd6a0` |
| TLSH | `T1BE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSi:SDjxB4m5n8XlaPWi+d+a4TjxQP4Q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_014_77aa11e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77aa11e2c33a63319b9707422bb3f4d0629df7cac0bc7b0edb358c49d0af8fca"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:36:07"
  condition:
    hash.sha256(0, filesize) == "77aa11e2c33a63319b9707422bb3f4d0629df7cac0bc7b0edb358c49d0af8fca"
}
```

### Sample 15: `46b48e42319bb1cb`

| Field | Value |
|---|---|
| SHA-256 | `46b48e42319bb1cbbdc3795f13e1134d63193fbcf812bf1e3f93e49484b8f973` |
| Family label | `unknown` |
| File name | `atomic.mips` |
| File type | `elf` |
| First seen | `2026-12-04 00:36:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64fa152a8ed8ad6a4ad20ed2d4ba510a` |
| SHA-1 | `2ae4a4efee30ecc08c593b80174c9d3642683897` |
| SHA-256 | `46b48e42319bb1cbbdc3795f13e1134d63193fbcf812bf1e3f93e49484b8f973` |
| SHA3-384 | `8ef03068535caf66df7eb8f9b9c91ffe43fa08ed125221cfca853bc28f1eae37f7aa2f926107606e702252968948f7fa` |
| TLSH | `T1BD936C53D6654F4EC40B633149F28B3053764E220EF67B8A56A8FD24BA761BC4D4FAE0` |
| SSDEEP | `1536:HrqSJ7WWj2cIJzaz9DJDs+wqEWJqvzXpsiB9kdCjG8RcaiQR5RZnOf0S19qufhp/:LqSJ7WK9DJDs+wqEWQzXpsivJy8PiQRo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_46b48e42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46b48e42319bb1cbbdc3795f13e1134d63193fbcf812bf1e3f93e49484b8f973"
    family = "unknown"
    file_name = "atomic.mips"
    file_type = "elf"
    first_seen = "2026-12-04 00:36:03"
  condition:
    hash.sha256(0, filesize) == "46b48e42319bb1cbbdc3795f13e1134d63193fbcf812bf1e3f93e49484b8f973"
}
```

### Sample 16: `d4c429a7e9896cd4`

| Field | Value |
|---|---|
| SHA-256 | `d4c429a7e9896cd442f3851c7f6a749319b6b16404a2e59f3f4870894a6168fe` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:33:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cf0007d213befff7b9c8088b5bebabf2` |
| SHA-1 | `81dcb6eec2608052c35b18bdd612070f2350d8da` |
| SHA-256 | `d4c429a7e9896cd442f3851c7f6a749319b6b16404a2e59f3f4870894a6168fe` |
| SHA3-384 | `bbe099b2c52d2fe777b057a6c856749f2b7f660428377c0b2bb0c3dc387cff818e128d4ef134ed5f66b3cebf5e44ca90` |
| TLSH | `T1EA556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSS:SDjxB4m5n8XlaPWi+d+a4TjxQP4s` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_016_d4c429a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4c429a7e9896cd442f3851c7f6a749319b6b16404a2e59f3f4870894a6168fe"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:33:04"
  condition:
    hash.sha256(0, filesize) == "d4c429a7e9896cd442f3851c7f6a749319b6b16404a2e59f3f4870894a6168fe"
}
```

### Sample 17: `75fb43773feda413`

| Field | Value |
|---|---|
| SHA-256 | `75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889` |
| Family label | `Mirai` |
| File name | `75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889` |
| File type | `elf` |
| First seen | `2026-12-04 00:31:04` |
| Reporter | `acidripp` |
| Tags | `Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3702d0a1d76c6b5103f56487b44acb05` |
| SHA-1 | `e579fbf9825bd520e77ced195e39d459a479023e` |
| SHA-256 | `75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889` |
| SHA3-384 | `5480c4997cc08896143dc2191bb4a34d026c77d62780c1fdd293d7afc59cbb1b07218279d28385c46bfbd49cfe492a4c` |
| TLSH | `T1F17312E01BB5178C1236E8383BDD306E9124723A329A39646D97518EF917703B673DBD` |
| SSDEEP | `1536:87vbq1lGAXSEYQjbChaAU2yU23M51DjZgSQAvcYkFtZTjzBb:8D+CAXFYQChaAUk5ljnQssl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_75fb4377
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889"
    family = "Mirai"
    file_name = "75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889"
    file_type = "elf"
    first_seen = "2026-12-04 00:31:04"
  condition:
    hash.sha256(0, filesize) == "75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889"
}
```

### Sample 18: `d7aa1517d384668c`

| Field | Value |
|---|---|
| SHA-256 | `d7aa1517d384668cd252b2f6f89edf6e2309b6d47a948a818333188ad0b66d15` |
| Family label | `Mirai` |
| File name | `arm` |
| File type | `elf` |
| First seen | `2026-12-04 00:27:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7669579f13e1a5ff0a66559ad2e48355` |
| SHA-1 | `4fc0f3f5c8441e70dd205aed01d931787c6479f2` |
| SHA-256 | `d7aa1517d384668cd252b2f6f89edf6e2309b6d47a948a818333188ad0b66d15` |
| SHA3-384 | `a2d1f124783d0c2ae415f25ae1c565dac382ccb0e33569ed67d60dd7c773b1bb57099a3231ec1d7ecd2c5f20d5423a44` |
| TLSH | `T13E830955F8929A23C6D552BFFA0F82DD3B2213E8E2DE3207DD156F10368A96B0D3B151` |
| TELFHASH | `t19ab012e5458c0156425e32474ece33809a11710003c1281396aafb0342d3088f00f432` |
| SSDEEP | `1536:KXEPLUXEaVkbWwXkQyuPvVCHlHnhLhZ36Z2YNDL0x8OmMV1wxYkalZzvCjn5u:7PL3aTwquPv0FHLZ30DQC1i1CTgDkn5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_d7aa1517
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7aa1517d384668cd252b2f6f89edf6e2309b6d47a948a818333188ad0b66d15"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-04 00:27:05"
  condition:
    hash.sha256(0, filesize) == "d7aa1517d384668cd252b2f6f89edf6e2309b6d47a948a818333188ad0b66d15"
}
```

### Sample 19: `f98adac6490970e6`

| Field | Value |
|---|---|
| SHA-256 | `f98adac6490970e60e86939d3b0cc7b5b595007f20f95341cf58422b5ba0f29a` |
| Family label | `unknown` |
| File name | `macho_f98adac64909.bin` |
| File type | `macho` |
| First seen | `2026-12-04 00:26:35` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c66699112c5ec24ac55c4a902a18cc71` |
| SHA-1 | `f7ddb9c45b5d8b3240b961ca2f9515b8b9963e91` |
| SHA-256 | `f98adac6490970e60e86939d3b0cc7b5b595007f20f95341cf58422b5ba0f29a` |
| SHA3-384 | `969195401f79719f5dd3d3907c12d4b661421dd41e9d1a4d87159fd74fef080e8cab8e83c5b1463f807079a1ca0b3877` |
| TLSH | `T1934622448F6F8097C99941336CDE4F1589703180DE88DECA1751A2AADE373E3766B4BB` |
| SSDEEP | `49152:aiviTkhFQiYnos+7R8HrLxNOFDzRS06nnZv5dCAyhihrqaKnA0sfp8/NpLtsZDfI:aip6ZvXq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_f98adac6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f98adac6490970e60e86939d3b0cc7b5b595007f20f95341cf58422b5ba0f29a"
    family = "unknown"
    file_name = "macho_f98adac64909.bin"
    file_type = "macho"
    first_seen = "2026-12-04 00:26:35"
  condition:
    hash.sha256(0, filesize) == "f98adac6490970e60e86939d3b0cc7b5b595007f20f95341cf58422b5ba0f29a"
}
```

### Sample 20: `8222fe9ccbbc03ab`

| Field | Value |
|---|---|
| SHA-256 | `8222fe9ccbbc03ab00f15cd32da814b4bf762e6744d850cb06e1ebdff7d3e216` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:26:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b769d22e5f2ebc31d96910a3a673d4ea` |
| SHA-1 | `e96d369c66ff6471170525392330073919f531bb` |
| SHA-256 | `8222fe9ccbbc03ab00f15cd32da814b4bf762e6744d850cb06e1ebdff7d3e216` |
| SHA3-384 | `905e5815edd0b3118159f208578b09372e9956af7513ce38accdeb3d6ceb41beccef84ac392c5391d89e3ef35b711f2a` |
| TLSH | `T128563A47F85491A9C0AED130C6669293BB717C884B3027D36B50FBB92F77BD4AA79310` |
| TELFHASH | `t17bb2ddb45bbc70f1a656ca66f3b270b4d63318b463e574b14037bc52efa0e481ca6827` |
| GIMPHASH | `3026a22a50ba07daf23d0fb07c2cf2c16610cf8ded0a3683a7ae5514534d6d08` |
| SSDEEP | `49152:L4OGxrrb/TxvO90dL3BmAFd4A64nsfJYaUBovoZAcXMzzEfQl0lveqT4rst3g7+w:iaUz86eJYT91YdLEiTvaKkhfPE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_8222fe9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8222fe9ccbbc03ab00f15cd32da814b4bf762e6744d850cb06e1ebdff7d3e216"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:26:06"
  condition:
    hash.sha256(0, filesize) == "8222fe9ccbbc03ab00f15cd32da814b4bf762e6744d850cb06e1ebdff7d3e216"
}
```

### Sample 21: `468f43560ab6107a`

| Field | Value |
|---|---|
| SHA-256 | `468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61` |
| Family label | `unknown` |
| File name | `468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61.bin` |
| File type | `zip` |
| First seen | `2026-12-04 00:24:53` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `451862341bc699b97f1f202d9b7d8667` |
| SHA-1 | `13e218e235c500967d32f85a72e71323dc3bd220` |
| SHA-256 | `468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61` |
| SHA3-384 | `525d9da652aed8b1d1b1cd39e1c93cfaca989552a09822f264b7f3203b6b592e54b584a197ce544d3066894fae3beccf` |
| TLSH | `T10DA42360A34E7FEDE491535D5E5A4B2A0F07834F92B8234AFEB5DCA74EE104C2A4117E` |
| SSDEEP | `12288:u5ztLLiKNQQvKwqkwll3zVnBU0wZr+X2t5RamUSsVPI68f40:urNbtqkwl5Ud+XiRatlAL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_468f4356
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61"
    family = "unknown"
    file_name = "468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61.bin"
    file_type = "zip"
    first_seen = "2026-12-04 00:24:53"
  condition:
    hash.sha256(0, filesize) == "468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61"
}
```

### Sample 22: `4c9140573dea78d0`

| Field | Value |
|---|---|
| SHA-256 | `4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1` |
| Family label | `unknown` |
| File name | `4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1.bin` |
| File type | `zip` |
| First seen | `2026-12-04 00:24:34` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f4496c908ed691e294d77792126bc379` |
| SHA-1 | `6d804ea7ed2c02e144448a0ec1437a12779b2826` |
| SHA-256 | `4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1` |
| SHA3-384 | `221c956534cff2ef328d9e025568ec6118613dba1ff0b92b08836eb4349609fa3acab1f4ddc339604981bd42b1544775` |
| TLSH | `T157A42360A74E7FEDE491535D5E5A4B2A0F03834F92B8234AFEB5DCA74EE104C2A4117E` |
| SSDEEP | `12288:U5ztLLiKNQgvKwqkwll3zVnBU0wZr+X2t5RamUSsVPI68f4i:UrNTtqkwl5Ud+XiRatlA9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_4c914057
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1"
    family = "unknown"
    file_name = "4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1.bin"
    file_type = "zip"
    first_seen = "2026-12-04 00:24:34"
  condition:
    hash.sha256(0, filesize) == "4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1"
}
```

### Sample 23: `3e8824a20bc466f4`

| Field | Value |
|---|---|
| SHA-256 | `3e8824a20bc466f4fef8c9e3fad6adfcf9afb094f95a2c341c744532c6c99c3d` |
| Family label | `unknown` |
| File name | `3e8824a20bc466f4.bin` |
| File type | `exe` |
| First seen | `2026-12-04 00:23:57` |
| Reporter | `Tuxxin` |
| Tags | `exe, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1414c1398c73bbcdec7e4b1ff62d8d0` |
| SHA-1 | `c0f4a2f3b4ea091f031e947a9c4c3b3ada5358dd` |
| SHA-256 | `3e8824a20bc466f4fef8c9e3fad6adfcf9afb094f95a2c341c744532c6c99c3d` |
| SHA3-384 | `c827567d0c5f08f0a11288b525f5c1380eea99410c8e62fdfbcd78378f68f347315c664a52c1710e7ed04c78c51d88bf` |
| IMPHASH | `d27adcc63481fa934ef3ba9e672732b2` |
| TLSH | `T1ADA66C57F19350ECC56FD170861BA772BA71F8290134BE7F2664EB312E22E505B2EB18` |
| SSDEEP | `98304:jYghwKkstlv0xqA63o/WudDXMlW56d1Q4F0M4MxfPgE+VxXegxqhi4cdZ9fACHTZ:ssftYWgQjasf3vcu` |
| ICON-DHASH | `f8e4b4d959d6c678` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_3e8824a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e8824a20bc466f4fef8c9e3fad6adfcf9afb094f95a2c341c744532c6c99c3d"
    family = "unknown"
    file_name = "3e8824a20bc466f4.bin"
    file_type = "exe"
    first_seen = "2026-12-04 00:23:57"
  condition:
    hash.sha256(0, filesize) == "3e8824a20bc466f4fef8c9e3fad6adfcf9afb094f95a2c341c744532c6c99c3d"
}
```

### Sample 24: `a5e58794d2c01dad`

| Field | Value |
|---|---|
| SHA-256 | `a5e58794d2c01dad0ec006bb74c38986508940546a9be593f4094f0286ee4408` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:23:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83104bcd3eea7709317a4671fbb77f5a` |
| SHA-1 | `5f949640959804d2591705469d8eaf9643e0f586` |
| SHA-256 | `a5e58794d2c01dad0ec006bb74c38986508940546a9be593f4094f0286ee4408` |
| SHA3-384 | `ceaf35d1aca3aeee463a5b773ab58616d35f09cfd91ed48fd047229d0b1e062676e74ecfb8f8eb9b0f5b560b1c91d432` |
| TLSH | `T17A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSv:SDjxB4m5n8XlaPWi+d+a4TjxQP4N` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_024_a5e58794
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5e58794d2c01dad0ec006bb74c38986508940546a9be593f4094f0286ee4408"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:23:04"
  condition:
    hash.sha256(0, filesize) == "a5e58794d2c01dad0ec006bb74c38986508940546a9be593f4094f0286ee4408"
}
```

### Sample 25: `dda9643a4c221c38`

| Field | Value |
|---|---|
| SHA-256 | `dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386` |
| Family label | `Mirai` |
| File name | `dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386` |
| File type | `elf` |
| First seen | `2026-12-04 00:18:16` |
| Reporter | `Portfwd` |
| Tags | `arm, elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c892a74b4c663c652a82bbf1b0b8ea9c` |
| SHA-1 | `04edc9369ebff1f3a1bc99076a25b54edc7651c4` |
| SHA-256 | `dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386` |
| SHA3-384 | `7a35ab990ef1f99b99160a347f6438e8cddf7ab7adda015b4d2421eb1d77f1e92a5d828986d3e52c5704bfb54dbcd20d` |
| TLSH | `T192E44A55F880DFA1CAC12576FA4D86AC73174BB9C2E7720689154B343BEB86B0F3A741` |
| TELFHASH | `t1d0e0204b26e21fb4c2f5a3411066250acd1d1d5a7f6139d30f5d7e4d88159d030f0c35` |
| SSDEEP | `12288:pNONKU3WVaHS0XiBYcfr9lb3TOA8gUqhHhR3990MI/k6pbkxM8:zWsJXO3qhHhR/0Mla` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_dda9643a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386"
    family = "Mirai"
    file_name = "dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386"
    file_type = "elf"
    first_seen = "2026-12-04 00:18:16"
  condition:
    hash.sha256(0, filesize) == "dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386"
}
```

### Sample 26: `c234631593131db7`

| Field | Value |
|---|---|
| SHA-256 | `c234631593131db7620ca8cba54e1928946035f0622d188a06c9fa19a0143bfd` |
| Family label | `unknown` |
| File name | `bin` |
| File type | `elf` |
| First seen | `2026-12-04 00:17:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `93e92b7acd21a11da5bf69b351a87fdd` |
| SHA-1 | `0d30bafc70e9ea86a99206d7393d1ee85b4609d5` |
| SHA-256 | `c234631593131db7620ca8cba54e1928946035f0622d188a06c9fa19a0143bfd` |
| SHA3-384 | `8b141487b5a5203ca92de578da11188307c836d3dd2caf12cdbd16795d3409d10fa90a4c7f508bd3f96b5f6e0f1165c5` |
| TLSH | `T16D563947F89091E8C0AED170C6669253BA717C884B3427D36B50FBB92F77BD4AA79310` |
| TELFHASH | `t1a1b2ddb45bbc70b1a656ca66f3b270b4d63318b463e574b14037bc52efe0e481ca6867` |
| GIMPHASH | `3026a22a50ba07daf23d0fb07c2cf2c16610cf8ded0a3683a7ae5514534d6d08` |
| SSDEEP | `49152:tv53TKik0rb/TBvO90dL3BmAFd4A64nsfJijJ7P8AERoEjIQtxC7aJSIlqD4w6EV:tc0jJVEVJ6cwvci4ciE0tIGkNhE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_c2346315
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c234631593131db7620ca8cba54e1928946035f0622d188a06c9fa19a0143bfd"
    family = "unknown"
    file_name = "bin"
    file_type = "elf"
    first_seen = "2026-12-04 00:17:07"
  condition:
    hash.sha256(0, filesize) == "c234631593131db7620ca8cba54e1928946035f0622d188a06c9fa19a0143bfd"
}
```

### Sample 27: `ee20055d360816b5`

| Field | Value |
|---|---|
| SHA-256 | `ee20055d360816b58b47a5218317897ff17018034483949a01a74b50677bc782` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-04 00:17:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33b2ddae8bba6261284934a90b679591` |
| SHA-1 | `f691db2b022b0587e2c8b3e03f01c707e33199bf` |
| SHA-256 | `ee20055d360816b58b47a5218317897ff17018034483949a01a74b50677bc782` |
| SHA3-384 | `d63704e160a56cfd6e07fcb39235d1c68bff2c54f01c8cd85aa1a8f8d2f72b7103176270087bea9ded60466c427698cc` |
| TLSH | `T1B2556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSO:SDjxB4m5n8XlaPWi+d+a4TjxQP4A` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_027_ee20055d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee20055d360816b58b47a5218317897ff17018034483949a01a74b50677bc782"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:17:03"
  condition:
    hash.sha256(0, filesize) == "ee20055d360816b58b47a5218317897ff17018034483949a01a74b50677bc782"
}
```

### Sample 28: `d3b7e58958bd19e5`

| Field | Value |
|---|---|
| SHA-256 | `d3b7e58958bd19e5e874e677906ecc0b97c8df95b93fd1ea3e42c3b045fa5a4c` |
| Family label | `unknown` |
| File name | `REPOS.apk` |
| File type | `apk` |
| First seen | `2026-12-04 00:02:43` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d4bd3a4c3509b45705a6f3c65a90501` |
| SHA-1 | `68b6ce30d89e5007ab2502f613d5cc98dfeed8ac` |
| SHA-256 | `d3b7e58958bd19e5e874e677906ecc0b97c8df95b93fd1ea3e42c3b045fa5a4c` |
| SHA3-384 | `10d86bce57051a745e9f57eb0d7773c6ece4f171175e75c94f04c15bc9a619c4221baf371ee9160ab55b3e820316b87c` |
| TLSH | `T12467236BFB89A976C4F6C3310831A72565478C318FA396CB8904327C68F76D11F99EC9` |
| SSDEEP | `786432:EQvtUt7hlPJ8XARSBU+WdJbNYeVqnxcz/dIPAGCSZ:EQvO5P2QRoU+WdJbND4nx4/dECSZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_d3b7e589
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3b7e58958bd19e5e874e677906ecc0b97c8df95b93fd1ea3e42c3b045fa5a4c"
    family = "unknown"
    file_name = "REPOS.apk"
    file_type = "apk"
    first_seen = "2026-12-04 00:02:43"
  condition:
    hash.sha256(0, filesize) == "d3b7e58958bd19e5e874e677906ecc0b97c8df95b93fd1ea3e42c3b045fa5a4c"
}
```

### Sample 29: `dab05c9d7ec66718`

| Field | Value |
|---|---|
| SHA-256 | `dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b` |
| Family label | `unknown` |
| File name | `atomic.arm7` |
| File type | `elf` |
| First seen | `2026-12-03 23:57:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94c234fc54e698fc38a071af8c375792` |
| SHA-1 | `c3494d7df22a2bf97d07088e2d2574b7e9ebcc5a` |
| SHA-256 | `dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b` |
| SHA3-384 | `da321bb06582f6a336c2cc6f554f4d79d4abad7b27d7db7f1253c8ac05c499c007c968aef69e668dc223d8ebb2be395b` |
| TLSH | `T1D87307E1FE82DA41C5C538FAF92E45C83383076CC7EE32469E019B3569DF9594A3EA41` |
| SSDEEP | `1536:KrNDHZsMBsNVGkynOq63m0jq3HC2kIcTiLZ7SSXh2BkvXOrn+dLE7:yJOXdKOq6W0jq3o0vhYkvs+dI7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_dab05c9d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b"
    family = "unknown"
    file_name = "atomic.arm7"
    file_type = "elf"
    first_seen = "2026-12-03 23:57:18"
  condition:
    hash.sha256(0, filesize) == "dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b"
}
```

### Sample 30: `570d2637f4836195`

| Field | Value |
|---|---|
| SHA-256 | `570d2637f48361956ca155945721555c20d3543e5babbe3072e329449954d1b5` |
| Family label | `unknown` |
| File name | `atomic.arm7` |
| File type | `elf` |
| First seen | `2026-12-03 23:57:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3f7dd0b024c2195d6ea201112af1c9a` |
| SHA-1 | `4b8f8cd88031bde5ae0875187d1e91234ce27ff0` |
| SHA-256 | `570d2637f48361956ca155945721555c20d3543e5babbe3072e329449954d1b5` |
| SHA3-384 | `90dbcb07bda5d90d4e48f86187862c51e282e1a80900bc29ce2eac780f63289690d6f2983515ab4c756f22c7a51ae604` |
| TLSH | `T1F703F11067456AE5D0B029F1BA348645660E8BFCF476399720B1C884E9CB5DFF2ED90F` |
| SSDEEP | `768:hOsbqvVeSZEt0jL2T2HOvDcHG9KOq3KzwqHYDqXBs07A99xTXJy3UfT:hevV7amjLC6G9Hqaz6Sie09n3T` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_570d2637
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "570d2637f48361956ca155945721555c20d3543e5babbe3072e329449954d1b5"
    family = "unknown"
    file_name = "atomic.arm7"
    file_type = "elf"
    first_seen = "2026-12-03 23:57:03"
  condition:
    hash.sha256(0, filesize) == "570d2637f48361956ca155945721555c20d3543e5babbe3072e329449954d1b5"
}
```

### Sample 31: `7dd33bdded7141e8`

| Field | Value |
|---|---|
| SHA-256 | `7dd33bdded7141e8d01faa92b3e81990e15248962816e1e69c60a9c12548f359` |
| Family label | `njrat` |
| File name | `080dd250328a9e9f60e908781277dd7b.exe` |
| File type | `exe` |
| First seen | `2026-12-03 23:55:14` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `080dd250328a9e9f60e908781277dd7b` |
| SHA-1 | `3d4035fadc48feef8480390b9ce31a387ef5b814` |
| SHA-256 | `7dd33bdded7141e8d01faa92b3e81990e15248962816e1e69c60a9c12548f359` |
| SHA3-384 | `c664a7a69b48f2accace4d745adbfcc427a3565bee9a8104643b07f1525431e76db920d2d332dd249c2df264b0e78077` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1FCA22B8E77A48619C3AD1AB449E3232543F1F28BC951DF4B1CDA50DE6F236D06242AFD` |
| SSDEEP | `384:8W65USllXMjABSAf5hahmHuaOWQ+dcs//34LAZSTQXL8/s30zi7/:d65UqlXeA9hkMCWQuHqC/` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_031_7dd33bdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7dd33bdded7141e8d01faa92b3e81990e15248962816e1e69c60a9c12548f359"
    family = "njrat"
    file_name = "080dd250328a9e9f60e908781277dd7b.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:55:14"
  condition:
    hash.sha256(0, filesize) == "7dd33bdded7141e8d01faa92b3e81990e15248962816e1e69c60a9c12548f359"
}
```

### Sample 32: `1c055cb4b2c68bf4`

| Field | Value |
|---|---|
| SHA-256 | `1c055cb4b2c68bf447bc84d49bd3a25440b0d7a72ee72ad8803c20fa456f3027` |
| Family label | `njrat` |
| File name | `0792efa394b4525630e3095787583f5a.exe` |
| File type | `exe` |
| First seen | `2026-12-03 23:55:09` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0792efa394b4525630e3095787583f5a` |
| SHA-1 | `eeb9a7a9bee982f7b14335b3db0bc414c80fadd0` |
| SHA-256 | `1c055cb4b2c68bf447bc84d49bd3a25440b0d7a72ee72ad8803c20fa456f3027` |
| SHA3-384 | `edaf3d867a58093d46aed2313f622bac4ece874c9f82d5b58aa53ddaa74ade6b5da3860a949c07f70c2efcd04e18d137` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T196432844BFEA4A05E2BD8F3468F655150634AA63E532EB1F4CD668EB13327C58C40FE6` |
| SSDEEP | `768:4ePpUKt1ManMr3Z2NaDyBmH3UekSNZmwFvfu0YMDHPs5L7XJSxI3pmHm:4ey4DnFNaDyByfDgwsNMDwXExI3pmHm` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_032_1c055cb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c055cb4b2c68bf447bc84d49bd3a25440b0d7a72ee72ad8803c20fa456f3027"
    family = "njrat"
    file_name = "0792efa394b4525630e3095787583f5a.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:55:09"
  condition:
    hash.sha256(0, filesize) == "1c055cb4b2c68bf447bc84d49bd3a25440b0d7a72ee72ad8803c20fa456f3027"
}
```

### Sample 33: `88e238a253e881dc`

| Field | Value |
|---|---|
| SHA-256 | `88e238a253e881dc66dba5bd33f57b7e9e600c6edd28f2df82dafe99a5aba436` |
| Family label | `unknown` |
| File name | `RobloxUpdater.exe` |
| File type | `exe` |
| First seen | `2026-12-03 23:54:34` |
| Reporter | `Daydream` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2dd430097817db0f5e960e567ad711a7` |
| SHA-1 | `192ca0a11bb9b09d90f399ee24b5121ecdeb3f9c` |
| SHA-256 | `88e238a253e881dc66dba5bd33f57b7e9e600c6edd28f2df82dafe99a5aba436` |
| SHA3-384 | `9edcd95ce1ef03f217a02ff81070aea99071ed893fe49c92375e2129448b097f167082fbbc2f9f0888e0ea81777009f0` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T169E2720567FA8208F1FF5F3169B242244B37BE566839C71E088D594E0FB3B849925FA3` |
| SSDEEP | `384:JAlOUhOuUiUiMwNrOvIuPHwaUbYwjNafgQ3kceE5wZpEiNmdmQGke:VuUirkvxPjUb5u5WE5GpEsmwQGJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_88e238a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88e238a253e881dc66dba5bd33f57b7e9e600c6edd28f2df82dafe99a5aba436"
    family = "unknown"
    file_name = "RobloxUpdater.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:54:34"
  condition:
    hash.sha256(0, filesize) == "88e238a253e881dc66dba5bd33f57b7e9e600c6edd28f2df82dafe99a5aba436"
}
```

### Sample 34: `772dd2997315e562`

| Field | Value |
|---|---|
| SHA-256 | `772dd2997315e56247638f11367488e249041df5208ad65fdcd91667e6d10ace` |
| Family label | `unknown` |
| File name | `EvilD_conhost_pure.dll` |
| File type | `dll` |
| First seen | `2026-12-03 23:54:31` |
| Reporter | `Daydream` |
| Tags | `dll` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5048a8e5289468a9ac3fc2fb345b438f` |
| SHA-1 | `b5fe44d8798cfe522cacd524e489d196ade5843b` |
| SHA-256 | `772dd2997315e56247638f11367488e249041df5208ad65fdcd91667e6d10ace` |
| SHA3-384 | `8fdd49b6df8b649827f05185948445a42a75d70b86751c93124aa580269547bcae451c9124ad2c3b8d438726af7a474c` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T162F1B50477FC4A13F6BF93798EF6C7015BB5B486A931CB4E48C4D06C2996B808900FB2` |
| SSDEEP | `96:FwYXzvWP7XmhBoiwA1W3RvTioqFtmRoIEp9wCz9x7YUrYI8aA0MSp9YWylwkKCoT:t7WzJA43R7ioxE7QUMI8akzKDx/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_772dd299
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "772dd2997315e56247638f11367488e249041df5208ad65fdcd91667e6d10ace"
    family = "unknown"
    file_name = "EvilD_conhost_pure.dll"
    file_type = "dll"
    first_seen = "2026-12-03 23:54:31"
  condition:
    hash.sha256(0, filesize) == "772dd2997315e56247638f11367488e249041df5208ad65fdcd91667e6d10ace"
}
```

### Sample 35: `87e9fddaedd0a262`

| Field | Value |
|---|---|
| SHA-256 | `87e9fddaedd0a26220c3ff64f0f0361e8553bb95ebd034a8f5d787b4a3c6f087` |
| Family label | `unknown` |
| File name | `credui.dll` |
| File type | `exe` |
| First seen | `2026-12-03 23:54:29` |
| Reporter | `Daydream` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76ab43cf754c72641aafab9f5a6e1174` |
| SHA-1 | `d3d58b5eeb19708d28b004f9f57ee69d508c15f6` |
| SHA-256 | `87e9fddaedd0a26220c3ff64f0f0361e8553bb95ebd034a8f5d787b4a3c6f087` |
| SHA3-384 | `5626ec5bd01a2090930f7bb47ad439217a232e8d1211ed40c5a8bf7909435669635a56580d5c1f594313bb3d265a54b9` |
| IMPHASH | `b295163ca88de5191cf73f7830d4c2e4` |
| TLSH | `T121641241DF89C197F442893D45EF44128BAA6F0A4B596AEF306390487DF7FD5A4B20E8` |
| SSDEEP | `6144:N3OX248IryHNXhSMv5UjRrgs/rs3/QUKzLT:OletXhSGGZgsQ3A` |
| ICON-DHASH | `022044b65a08c002` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_87e9fdda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87e9fddaedd0a26220c3ff64f0f0361e8553bb95ebd034a8f5d787b4a3c6f087"
    family = "unknown"
    file_name = "credui.dll"
    file_type = "exe"
    first_seen = "2026-12-03 23:54:29"
  condition:
    hash.sha256(0, filesize) == "87e9fddaedd0a26220c3ff64f0f0361e8553bb95ebd034a8f5d787b4a3c6f087"
}
```

### Sample 36: `b2e36e648cbbc50c`

| Field | Value |
|---|---|
| SHA-256 | `b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a` |
| Family label | `unknown` |
| File name | `pure_current_direct.exe` |
| File type | `exe` |
| First seen | `2026-12-03 23:54:26` |
| Reporter | `Daydream` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5335e33268a9afe73d3b98965f95212f` |
| SHA-1 | `5283e77a9eb73bbc0140bcb4db889bbb453f27a2` |
| SHA-256 | `b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a` |
| SHA3-384 | `df8a680ddcdfaa35fb8224303b45f1d3c32bfc4868e479107bf2e8f36208cf7b1ccb5061ee2ad95764061e6cfd4ee94f` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D084491677984F57E68C3239C0D3D508AFB460D65AA2D39A578858A03F423D2FF4E2F5` |
| SSDEEP | `6144:5Kv4GPOxr9WGgqcQPBaeA0UozX4BB9TPiidgr6KQGaA:8AGPOxrI2xi8X4/xPii+pQ3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_b2e36e64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a"
    family = "unknown"
    file_name = "pure_current_direct.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:54:26"
  condition:
    hash.sha256(0, filesize) == "b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a"
}
```

### Sample 37: `d1b347bd3ce659a9`

| Field | Value |
|---|---|
| SHA-256 | `d1b347bd3ce659a96782e869e897a808194921d9901124c79d31371da4e37a2b` |
| Family label | `unknown` |
| File name | `Bruegel_Workshop_Abstracts.lnk` |
| File type | `lnk` |
| First seen | `2026-12-03 23:44:00` |
| Reporter | `SquiblydooBlog` |
| Tags | `lnk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab07f76f6dbf5222feda2d34f147c90d` |
| SHA-1 | `431f07c659cac7457064ce41ae2651fed81a1645` |
| SHA-256 | `d1b347bd3ce659a96782e869e897a808194921d9901124c79d31371da4e37a2b` |
| SHA3-384 | `be97a83b969cb67f77b127414aba7e3f0f75426194359bf83e5d722560422cb30833ca1ee11294ee7c469c2f198a2e4f` |
| TLSH | `T1D6941249BC18C55CDA33876984375088270DB2B368C968383D6D8BF27F5692CD1BFB96` |
| SSDEEP | `12288:yVDS21YNBdI6rcD/aIjs3BpvmV4iZRM/0HkE4T:yVDFmNf7rcD1jKBpvmVXZo0l4T` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `lnk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_d1b347bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1b347bd3ce659a96782e869e897a808194921d9901124c79d31371da4e37a2b"
    family = "unknown"
    file_name = "Bruegel_Workshop_Abstracts.lnk"
    file_type = "lnk"
    first_seen = "2026-12-03 23:44:00"
  condition:
    hash.sha256(0, filesize) == "d1b347bd3ce659a96782e869e897a808194921d9901124c79d31371da4e37a2b"
}
```

### Sample 38: `4aa96bbc870d85b5`

| Field | Value |
|---|---|
| SHA-256 | `4aa96bbc870d85b543188ba28e372fb88d820fdb923fe7cef8078b842d008cac` |
| Family label | `unknown` |
| File name | `TEPCO.apk` |
| File type | `apk` |
| First seen | `2026-12-03 23:36:35` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `efbcabc01bf6946a6d6d668ea8d957cd` |
| SHA-1 | `b9471050f22e7bcd5f7f880d7c33f1fb1d57edf6` |
| SHA-256 | `4aa96bbc870d85b543188ba28e372fb88d820fdb923fe7cef8078b842d008cac` |
| SHA3-384 | `1c0b6debc9d46e85d7fde0389ecaf8ed02683b5bd7d9b6d671b9042854df5da899ce97db4fa0ef7efae80bdfbfb1766b` |
| TLSH | `T1BB672357FB85AA7AC4F2833658759331640B9C358B53A2DB9910327C68F76D02EC9ECC` |
| SSDEEP | `786432:dJBeSxYY8rkOMnxklWzggB7bx/grP9jb7SGFISd29:dJBeSxYYSGklClvxYwiIci` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_4aa96bbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4aa96bbc870d85b543188ba28e372fb88d820fdb923fe7cef8078b842d008cac"
    family = "unknown"
    file_name = "TEPCO.apk"
    file_type = "apk"
    first_seen = "2026-12-03 23:36:35"
  condition:
    hash.sha256(0, filesize) == "4aa96bbc870d85b543188ba28e372fb88d820fdb923fe7cef8078b842d008cac"
}
```

### Sample 39: `37663793a968859b`

| Field | Value |
|---|---|
| SHA-256 | `37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59` |
| Family label | `MeshAgent` |
| File name | `Yandexchrome.exe` |
| File type | `exe` |
| First seen | `2026-12-03 23:32:58` |
| Reporter | `Daydream` |
| Tags | `exe, MeshAgent, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b5f701e7a97e42ee39902a88f62e8b5` |
| SHA-1 | `d1184204388208ca3f7d19c67311d075cb8a03b8` |
| SHA-256 | `37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59` |
| SHA3-384 | `a44671d70f834414abb0b266297c5774c49ce72e342edec8ac14c53e69b19ab8ff4b7b056640af2e28256d19fdf0e424` |
| IMPHASH | `66686c5b3148f211c00bcabaa4987164` |
| TLSH | `T137F58C92A7A400E8D877C13C86968217E7F2B81513709BCF59A48E7A1F636E11F3FB45` |
| SSDEEP | `49152:U4n5ZCHoyrBqACx5WKJjOxCAgo3vI2pMzJm/a1Dh2GK8sxeoKjlE9XDSTBZ78bIC:Xn5fyFmWaClAFDcHfnSyzzzzzz/j` |
| ICON-DHASH | `71c0b2968c8eec71` |

#### Technical Assessment

- The sample is tracked as `MeshAgent` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_MeshAgent_039_37663793
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59"
    family = "MeshAgent"
    file_name = "Yandexchrome.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:32:58"
  condition:
    hash.sha256(0, filesize) == "37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59"
}
```

### Sample 40: `36b0a8685d6dbf0b`

| Field | Value |
|---|---|
| SHA-256 | `36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14` |
| Family label | `unknown` |
| File name | `36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14.bin` |
| File type | `zip` |
| First seen | `2026-12-03 23:21:45` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec8d98e74725710bd685b36e1ff26a15` |
| SHA-1 | `2660b2ae3d87b69927c31ba4376f7239fefe804c` |
| SHA-256 | `36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14` |
| SHA3-384 | `8b1fdf826108f25c8c02242459cfa146900de9a9b528e9e327ed3ebecd7e4acd86c445fa344d8040e75906d5bceeba77` |
| TLSH | `T12855339BC17C28C84F7D0B277AFF425C92149EFC20410C776B5A44AA613D6DF8A7989B` |
| SSDEEP | `24576:ZzhEpmRoZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRs:4KoZ9bq+MmMEL+hcjXHC/wnwds` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_36b0a868
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14"
    family = "unknown"
    file_name = "36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14.bin"
    file_type = "zip"
    first_seen = "2026-12-03 23:21:45"
  condition:
    hash.sha256(0, filesize) == "36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14"
}
```

### Sample 41: `389ca62ccac3ccea`

| Field | Value |
|---|---|
| SHA-256 | `389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6` |
| Family label | `unknown` |
| File name | `389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6.bin` |
| File type | `zip` |
| First seen | `2026-12-03 23:21:26` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6897248325c65df94ab808a4e7081828` |
| SHA-1 | `e57cc73b2b8c244af4d05a6ea874a9467987366e` |
| SHA-256 | `389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6` |
| SHA3-384 | `a881013d038d1ffa3d6ab241947fda2932bde63be72dbc23714b1b9cb36139b24bb1449b7d764a6860b0fa00ad2f51db` |
| TLSH | `T197553387817C14848F7D07677BFFD46C62248EFC200608262B66189B693F79FC6B596B` |
| SSDEEP | `24576:RemeYTqfYHoZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRE:ReVwqwHoZ9bq+MmMEL+hcjXHC/wnwdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_389ca62c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6"
    family = "unknown"
    file_name = "389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6.bin"
    file_type = "zip"
    first_seen = "2026-12-03 23:21:26"
  condition:
    hash.sha256(0, filesize) == "389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6"
}
```

### Sample 42: `29f8fc3a8ee34ff7`

| Field | Value |
|---|---|
| SHA-256 | `29f8fc3a8ee34ff7050646cf19924f955280d1b8175340ec709684ea909753ca` |
| Family label | `unknown` |
| File name | `Fpmls_standalone.msi` |
| File type | `msi` |
| First seen | `2026-12-03 22:25:19` |
| Reporter | `smica83` |
| Tags | `msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f1831c5f12d1913159a73cda194a012` |
| SHA-1 | `ae1a462a85e0e40d48865298ab7df54f72ef9b90` |
| SHA-256 | `29f8fc3a8ee34ff7050646cf19924f955280d1b8175340ec709684ea909753ca` |
| SHA3-384 | `00aaca9a9be08ce395861c8057ef86e3dc34753cfdf8e0dd757372090ba9667d508e4184cbec5edfd70f3829b860e2e1` |
| TLSH | `T1B3842261310BCB07D6638FB18261DD52E6C37D831F2817439698B35CEC36F93666AB98` |
| SSDEEP | `6144:kzY6m/UF0sNQ4TxKk+Gzgi0XdeMGKoO2LpWx0TaN049wMeQHx8zCM7:WY6A8LKk+i0NebzO2LG+0m0x8zL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_29f8fc3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29f8fc3a8ee34ff7050646cf19924f955280d1b8175340ec709684ea909753ca"
    family = "unknown"
    file_name = "Fpmls_standalone.msi"
    file_type = "msi"
    first_seen = "2026-12-03 22:25:19"
  condition:
    hash.sha256(0, filesize) == "29f8fc3a8ee34ff7050646cf19924f955280d1b8175340ec709684ea909753ca"
}
```

### Sample 43: `a41810fb675839e2`

| Field | Value |
|---|---|
| SHA-256 | `a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a` |
| Family label | `unknown` |
| File name | `a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a.bin` |
| File type | `zip` |
| First seen | `2026-12-03 22:23:15` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72d5574c576df5c8d348a71e4fb186b7` |
| SHA-1 | `aa8769c5d869cfd233dfb624769d1b487d6f49df` |
| SHA-256 | `a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a` |
| SHA3-384 | `624eec021f484245d87ae32395858789761cae56564ca96a5dd853183c93b86341e66807a3a8b567e340173c39d35ac6` |
| TLSH | `T19DA4238274716D06C096CFBDE4C1AACAD06A023D35663BE5639294CABD940367F9BF13` |
| SSDEEP | `12288:Yr06dUv4SnAQPKTYNk/wm+iTcchv4xtHYc2OnZV:Yr06dUv4t1cNk/wjibhv4b2Onf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_a41810fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a"
    family = "unknown"
    file_name = "a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a.bin"
    file_type = "zip"
    first_seen = "2026-12-03 22:23:15"
  condition:
    hash.sha256(0, filesize) == "a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a"
}
```

### Sample 44: `f5f7d092ed6ea689`

| Field | Value |
|---|---|
| SHA-256 | `f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c` |
| Family label | `unknown` |
| File name | `f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c.bin` |
| File type | `zip` |
| First seen | `2026-12-03 22:22:56` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, detect-debug-environment, long-sleeps, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dbfa274f1cdb5ad1cd350509d99dfcb3` |
| SHA-1 | `7cff91aed7dd148bcaa2b7ddb1584dfc45acd5de` |
| SHA-256 | `f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c` |
| SHA3-384 | `0aae8f2734514229a789570c51367d8edfed2bf810b6e216b8ffb1c12f3f82e486c32a1835ba7d38d6e91f8754cfdccd` |
| TLSH | `T146A42360A34E7FEDE491535D5E5A4B2A0F03834F92B8234AFEB5DCA74EE114C2A4117E` |
| SSDEEP | `12288:55ztLLiKNQSvKwqkwll3zVnBU0wZr+X2t5RamUSsVPI68f49:5rNttqkwl5Ud+XiRatlAm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_f5f7d092
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c"
    family = "unknown"
    file_name = "f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c.bin"
    file_type = "zip"
    first_seen = "2026-12-03 22:22:56"
  condition:
    hash.sha256(0, filesize) == "f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c"
}
```

### Sample 45: `235ffa3aff7342a1`

| Field | Value |
|---|---|
| SHA-256 | `235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f` |
| Family label | `unknown` |
| File name | `235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f.bin` |
| File type | `zip` |
| First seen | `2026-12-03 22:22:35` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `274ee3bd17e9ee9178c9c06bdd8ead30` |
| SHA-1 | `7bfa8bc12bf1c21d86da34af0504c16ac79b765f` |
| SHA-256 | `235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f` |
| SHA3-384 | `0ca685af3bdd0f847edf378ca22083df1b74158372cc266753061f294c9ef0f862a31022e00b6b9e56dcea09dfe76c6f` |
| TLSH | `T1C4A42360A34E7FEDE491535D5E5A4B2A0F07834F92B8234AFEB5DCA74EE104C2A4117E` |
| SSDEEP | `12288:J5ztLLiKNQGvKwqkwll3zVnBU0wZr+X2t5RamUSsVPI68f49:JrNNtqkwl5Ud+XiRatlAm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_235ffa3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f"
    family = "unknown"
    file_name = "235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f.bin"
    file_type = "zip"
    first_seen = "2026-12-03 22:22:35"
  condition:
    hash.sha256(0, filesize) == "235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f"
}
```

### Sample 46: `1a87bd5904bf9321`

| Field | Value |
|---|---|
| SHA-256 | `1a87bd5904bf9321c7a8ebe076bf6894decf554c9f31dc83662e49572e9bb6da` |
| Family label | `unknown` |
| File name | `t.bat` |
| File type | `bat` |
| First seen | `2026-12-03 22:21:12` |
| Reporter | `smica83` |
| Tags | `bat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f98e6626d6f7c7315d92e5e443ffcd91` |
| SHA-1 | `33130242592d96beb442e9730da9967a5d3b3030` |
| SHA-256 | `1a87bd5904bf9321c7a8ebe076bf6894decf554c9f31dc83662e49572e9bb6da` |
| SHA3-384 | `5fc26fe646d0d09a2ba31588d9a07d6cf7c22b2de916973891c9e19cbd7f19b8ac3f5accee4d26f0c14c7ff44e0be412` |
| TLSH | `T19211C0AB40217336282556E031D48B4DB77F899733D06BCFDB164E1A102A8BDF1DD282` |
| SSDEEP | `24:8gx0vqhNLLCGqhKVFrqLNugchVFr7pLOqG7A2fSg:5oqrLeGqMFqLNUfFNLsn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `bat`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_1a87bd59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a87bd5904bf9321c7a8ebe076bf6894decf554c9f31dc83662e49572e9bb6da"
    family = "unknown"
    file_name = "t.bat"
    file_type = "bat"
    first_seen = "2026-12-03 22:21:12"
  condition:
    hash.sha256(0, filesize) == "1a87bd5904bf9321c7a8ebe076bf6894decf554c9f31dc83662e49572e9bb6da"
}
```

### Sample 47: `3053d88b23ff828f`

| Field | Value |
|---|---|
| SHA-256 | `3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316` |
| Family label | `unknown` |
| File name | `nzr.sh` |
| File type | `sh` |
| First seen | `2026-12-03 21:37:12` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d933fde2e2df66c9ef18814321b3398b` |
| SHA-1 | `3db352adeb20a007d8d219d1c32a02de0ac9c973` |
| SHA-256 | `3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316` |
| SHA3-384 | `d74e5f376f2a808f650cb584bc4395aa383e148d649db8acb04489a014a8f21de2a1e9f83f518e2da5006fb2cb520a80` |
| TLSH | `T17A51DD8679B3D63243CB84741F86B301E296654308A7D8D8B49E7D313FEA050FDA4E96` |
| SSDEEP | `48:fIVdtxzIInmfKjr1KG1efwFWZY4r/YNgNimQp/P8p1MlmlBFInKIYgVDF9jQul4f:qd78gmyjhwfkepbgnm/2nKI3VDv6wGHj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_3053d88b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316"
    family = "unknown"
    file_name = "nzr.sh"
    file_type = "sh"
    first_seen = "2026-12-03 21:37:12"
  condition:
    hash.sha256(0, filesize) == "3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316"
}
```

### Sample 48: `f02eb7621ec2609d`

| Field | Value |
|---|---|
| SHA-256 | `f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85` |
| Family label | `unknown` |
| File name | `f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85.bin` |
| File type | `zip` |
| First seen | `2026-12-03 21:26:47` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1d3690d65fba5a5d1ea8edd622885d20` |
| SHA-1 | `94e45785bbfcefa44b3f0fe4c1093eeac181d495` |
| SHA-256 | `f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85` |
| SHA3-384 | `b9e97df5c9af6429a2472b9f360297a43664fc13177fc4917e7720d268abfe9d0f1ff009f4f67c1897c4880939e24ef6` |
| TLSH | `T1B4553387C17C18C84F3E06D7ABAF995C72288EFC100304766A6618AB253E75F87795DE` |
| SSDEEP | `24576:DMZWoZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRr:DMZWoZ9bq+MmMEL+hcjXHC/wnwdr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_f02eb762
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85"
    family = "unknown"
    file_name = "f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85.bin"
    file_type = "zip"
    first_seen = "2026-12-03 21:26:47"
  condition:
    hash.sha256(0, filesize) == "f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85"
}
```

### Sample 49: `2a8389bd783adbc3`

| Field | Value |
|---|---|
| SHA-256 | `2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0` |
| Family label | `unknown` |
| File name | `2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0.bin` |
| File type | `zip` |
| First seen | `2026-12-03 21:26:27` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b18e118bb29713c025bab3ba9e0c81fc` |
| SHA-1 | `7421f4f8be0cf260ec7080c290ee5f49e0a2ba6d` |
| SHA-256 | `2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0` |
| SHA3-384 | `49c1b590fafbcf18947138311b3206de2e6896568c8ac608d561303a72c84ee1a14ea106fb03803bbb65b93b595dcfce` |
| TLSH | `T1D4A42360A34E7FEDE491535D5E5A4B2A0F07834F92B8234AFEB5DCA74EE104C2A4117E` |
| SSDEEP | `12288:n5ztLLiKNQyvKwqkwll3zVnBU0wZr+X2t5RamUSsVPI68f4/:nrNxtqkwl5Ud+XiRatlAU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_2a8389bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0"
    family = "unknown"
    file_name = "2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0.bin"
    file_type = "zip"
    first_seen = "2026-12-03 21:26:27"
  condition:
    hash.sha256(0, filesize) == "2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0"
}
```

### Sample 50: `5ab565ab4e4eae7a`

| Field | Value |
|---|---|
| SHA-256 | `5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-03 20:59:11` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f686d5c64ce898a2d5b258ec7a44ac4b` |
| SHA-1 | `a75cc0d12f7d6c1373b71ec3c1d3cb0dd7a7ea1a` |
| SHA-256 | `5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d` |
| SHA3-384 | `a6fbe7650cd1bbd6e87497db27a06525c3d36e3f33fc231a455dbbd08815f0a28e7b0613700352ab849df7cfdab01035` |
| TLSH | `T105B3930E2E358F7DF779C23587F74A21975873D626E0C688D2ACE9051E6034E641FBA8` |
| TELFHASH | `t174216a18893823f0c7715d9e6bedfe72e5a170db5a261e338e00e9add62d9418e00c2c` |
| SSDEEP | `3072:04LqQh8UubFQkG5SQ011GO0qUmL5ZbWAOwyg6UjGYqZQDHh8YQwC6E2wIAAArn5R:dOQh8tCowXTlqY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_5ab565ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-03 20:59:11"
  condition:
    hash.sha256(0, filesize) == "5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d"
}
```

### Sample 51: `8bb7e0e020cbc489`

| Field | Value |
|---|---|
| SHA-256 | `8bb7e0e020cbc489cc6538d429924bfb97c0d634b496c192b5f57bb9b4790e1d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-03 20:56:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af17b40cc2fb4fa9cc85af615e82e5f8` |
| SHA-1 | `487c3a05c68c597d7eb62cb3e7f6264e73aa3878` |
| SHA-256 | `8bb7e0e020cbc489cc6538d429924bfb97c0d634b496c192b5f57bb9b4790e1d` |
| SHA3-384 | `daf2c70a11656f60dc5d07593f0e459c346aeed6ecdc687da1368a79fdfdd014928264a9a006213eba11c6497208acda` |
| TLSH | `T10B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSD:SDjxB4m5n8XlaPWi+d+a4TjxQP4p` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_051_8bb7e0e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bb7e0e020cbc489cc6538d429924bfb97c0d634b496c192b5f57bb9b4790e1d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-03 20:56:04"
  condition:
    hash.sha256(0, filesize) == "8bb7e0e020cbc489cc6538d429924bfb97c0d634b496c192b5f57bb9b4790e1d"
}
```

### Sample 52: `cdc9470dcad09f97`

| Field | Value |
|---|---|
| SHA-256 | `cdc9470dcad09f97ed4845b5f4a7dadfc011fd9ff57a4087d234ccf4f12ed778` |
| Family label | `VenomRAT` |
| File name | `VenomRAT_v6.0.3_stage2_cdc9470dcad0.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:53:35` |
| Reporter | `ph4ntom_rev` |
| Tags | `dotnet, exe, HVNC, RAT, Unpacked, VenomRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `424cfa72ab6e0f0e5fc65e54ff3b63d2` |
| SHA-1 | `7d31f29eac4acc68754f0bf49140375f23698d68` |
| SHA-256 | `cdc9470dcad09f97ed4845b5f4a7dadfc011fd9ff57a4087d234ccf4f12ed778` |
| SHA3-384 | `f7b1f5b914ec03784e7a912445bcb2ffae12de4b5e1289348275c773346a500e0188129f486b3a3976ddebef6d13c4c0` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T154734A013BE8CD2AF2AE47B9ACB256074DF4D1576112CE5E3CC440DD6A67BC58A037EA` |
| SSDEEP | `1536:OUhQcx/5z/CMfPMV6e9VdQuDI6H1bf/YM6QzcaLVclN:OUOcx/5bHfPMV6e9VdQsH1bfQM6QLBY` |

#### Technical Assessment

- The sample is tracked as `VenomRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VenomRAT_052_cdc9470d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdc9470dcad09f97ed4845b5f4a7dadfc011fd9ff57a4087d234ccf4f12ed778"
    family = "VenomRAT"
    file_name = "VenomRAT_v6.0.3_stage2_cdc9470dcad0.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:53:35"
  condition:
    hash.sha256(0, filesize) == "cdc9470dcad09f97ed4845b5f4a7dadfc011fd9ff57a4087d234ccf4f12ed778"
}
```

### Sample 53: `31402fe3c636fcea`

| Field | Value |
|---|---|
| SHA-256 | `31402fe3c636fcea4d24cc48d23ec353acab6c43fbdb8326d823f685a302897e` |
| Family label | `Mirai` |
| File name | `main_ppc` |
| File type | `elf` |
| First seen | `2026-12-03 20:53:28` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai, op-2026-020, PowerPC` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e3c0795d3170d650d896b2de5036886` |
| SHA-1 | `6cb68b06bdbaa8b320f47262526fbfa5659cf19d` |
| SHA-256 | `31402fe3c636fcea4d24cc48d23ec353acab6c43fbdb8326d823f685a302897e` |
| SHA3-384 | `9ca4a4174310483ce2d09645b4639179f42a8f3692b4d166d5d868a73fd143e9012f7e4b7b4f8a593fa80048ae49c643` |
| TLSH | `T197E2290332280B1FC8919634182E02A443BEAE5455F5B54FE95F6B274BB2F761C96FCE` |
| TELFHASH | `t1e4e06800fdb88b5d49e7aa70cc9d06a59503611360724b11cf14dbe0c83f460f70ca5e` |
| SSDEEP | `768:ljEuCkY9yRWPIRBUl56VRuxWaqMce4MNOn:lRUyziWkqMrLu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_31402fe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31402fe3c636fcea4d24cc48d23ec353acab6c43fbdb8326d823f685a302897e"
    family = "Mirai"
    file_name = "main_ppc"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:28"
  condition:
    hash.sha256(0, filesize) == "31402fe3c636fcea4d24cc48d23ec353acab6c43fbdb8326d823f685a302897e"
}
```

### Sample 54: `9209db77ca7ae23b`

| Field | Value |
|---|---|
| SHA-256 | `9209db77ca7ae23ba8803168c21a3e9b11187302207db4658d97a4d0f38ab79c` |
| Family label | `Mirai` |
| File name | `qtm.sh4` |
| File type | `elf` |
| First seen | `2026-12-03 20:53:22` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, elf-32-42, Mirai, op-2026-020` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d17e95c6b6857e96958336de10e72f7b` |
| SHA-1 | `1b0a3c1baa71da9c396c04d467703c59425f3e23` |
| SHA-256 | `9209db77ca7ae23ba8803168c21a3e9b11187302207db4658d97a4d0f38ab79c` |
| SHA3-384 | `3409b68bda995feb172dad014b8f62d98baab5a3c333de4f9fba04f2b4f32d8964a614ac3d513159537bbb46a2ad1fb2` |
| TLSH | `T1B8E22B3792488598D9961374C8A348B90F17FD05CB594E7FAAD48C834847F6CBF2739A` |
| TELFHASH | `t1e4e06800fdb88b5d49e7aa70cc9d06a59503611360724b11cf14dbe0c83f460f70ca5e` |
| SSDEEP | `768:3QW5jqdELRFwavH+/lqYyplIwLsLOO3gWjJdC+/NO/M:A8jqd88ub/DLsCO3gWn3b` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_9209db77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9209db77ca7ae23ba8803168c21a3e9b11187302207db4658d97a4d0f38ab79c"
    family = "Mirai"
    file_name = "qtm.sh4"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:22"
  condition:
    hash.sha256(0, filesize) == "9209db77ca7ae23ba8803168c21a3e9b11187302207db4658d97a4d0f38ab79c"
}
```

### Sample 55: `173c1133ad0daf65`

| Field | Value |
|---|---|
| SHA-256 | `173c1133ad0daf653b043eff9b062835910c4a340198cfbf774c87c38c593eab` |
| Family label | `Mirai` |
| File name | `main_x86` |
| File type | `elf` |
| First seen | `2026-12-03 20:53:16` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, i386, Mirai, op-2026-020` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a56119b949fedce71b90d26866a3af3d` |
| SHA-1 | `a6e096296adf7fddd4b5fbf4e0f235f7fec0437f` |
| SHA-256 | `173c1133ad0daf653b043eff9b062835910c4a340198cfbf774c87c38c593eab` |
| SHA3-384 | `40fdcafc603675be1492d3f8509738b61500ed44542ecdc1cc3d2d597f0d0d1cbb69804ba5cda361f061f2a198cfef09` |
| TLSH | `T1BDD24AD1A253DCF4CC56427CD463E23A6B39B462961FEE53935CDA63AC90784AE073B0` |
| TELFHASH | `t1e4e06800fdb88b5d49e7aa70cc9d06a59503611360724b11cf14dbe0c83f460f70ca5e` |
| SSDEEP | `384:fFcZfKwXh6gwYhTV6Xo6x4PzjCxV/k20hPTh5XA0jt/frpPX+u6b9sA8aIq:NcpKwXMUD6XfmzSG20hl5XBxXtI9tQq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_173c1133
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "173c1133ad0daf653b043eff9b062835910c4a340198cfbf774c87c38c593eab"
    family = "Mirai"
    file_name = "main_x86"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:16"
  condition:
    hash.sha256(0, filesize) == "173c1133ad0daf653b043eff9b062835910c4a340198cfbf774c87c38c593eab"
}
```

### Sample 56: `aa5e82fc53e939c6`

| Field | Value |
|---|---|
| SHA-256 | `aa5e82fc53e939c6cd98e5b04662a508e4b58967071d831bf6add50049871b0c` |
| Family label | `Mirai` |
| File name | `qtm.arm5` |
| File type | `elf` |
| First seen | `2026-12-03 20:53:10` |
| Reporter | `ph4ntom_rev` |
| Tags | `ARM, elf, Mirai, op-2026-020` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8fe7f3e13b83c75d1122cca06fb9861` |
| SHA-1 | `6fae203522c4134dd9e7cb7a14cf6cc417a2b9db` |
| SHA-256 | `aa5e82fc53e939c6cd98e5b04662a508e4b58967071d831bf6add50049871b0c` |
| SHA3-384 | `89b9e65e09a6fed1956e1da1780de6c3dadca6b6c55847eca129a0829806d1db5a09cd0014907af85ed72dfc54e94df3` |
| TLSH | `T1DBF20681B8824637C1E423BAABAF458D332577E8D2DF7317D8210B157B45A1F4E63B0A` |
| TELFHASH | `t1e4e06800fdb88b5d49e7aa70cc9d06a59503611360724b11cf14dbe0c83f460f70ca5e` |
| SSDEEP | `768:OJqhF94DqPGzhC43hhP6cG5ht0UD/bq5TDht+zz5NOJK:S49GqybvG5hZ/q5TDht+hsK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_aa5e82fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa5e82fc53e939c6cd98e5b04662a508e4b58967071d831bf6add50049871b0c"
    family = "Mirai"
    file_name = "qtm.arm5"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:10"
  condition:
    hash.sha256(0, filesize) == "aa5e82fc53e939c6cd98e5b04662a508e4b58967071d831bf6add50049871b0c"
}
```

### Sample 57: `f73e258b04cc5753`

| Field | Value |
|---|---|
| SHA-256 | `f73e258b04cc575390b9d13bb6560f08a0c33ed2e85d278090586b1c2dd9e010` |
| Family label | `Mirai` |
| File name | `qtm.arm6` |
| File type | `elf` |
| First seen | `2026-12-03 20:53:04` |
| Reporter | `ph4ntom_rev` |
| Tags | `ARM, elf, Mirai, op-2026-020` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e8f9463bc7e0c22d625a6bc6b0fa947` |
| SHA-1 | `274d8653cf326b703116e12c4b88785dad461548` |
| SHA-256 | `f73e258b04cc575390b9d13bb6560f08a0c33ed2e85d278090586b1c2dd9e010` |
| SHA3-384 | `8047c18befbde39d254e74add36920dac172a941ce560fee5aa12474f92bc403177fddb1bd0b04166b56c5bab9780926` |
| TLSH | `T1E3F21881AE92492BC5D4137EA67E42CC33646BA9C2EF7703C8101F59BB8569F0D27F52` |
| TELFHASH | `t1f0e06810fdb88b5d49e7aa70cc9d06a59903611360729b11df14dbf0d83f460f70ca5e` |
| SSDEEP | `768:+7yo68eeod4Ap9Um6poFXWF8HnH9f/mgwU6Ca/YNObTU:+7yoFeFd4FsXWGf/mjUJeTU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_f73e258b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f73e258b04cc575390b9d13bb6560f08a0c33ed2e85d278090586b1c2dd9e010"
    family = "Mirai"
    file_name = "qtm.arm6"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:04"
  condition:
    hash.sha256(0, filesize) == "f73e258b04cc575390b9d13bb6560f08a0c33ed2e85d278090586b1c2dd9e010"
}
```

### Sample 58: `c899ad5c366f0bf7`

| Field | Value |
|---|---|
| SHA-256 | `c899ad5c366f0bf7c602221f040291e1e1ce6bb707491ec99cd29691c63a9ef1` |
| Family label | `Mirai` |
| File name | `qtm.arm4` |
| File type | `elf` |
| First seen | `2026-12-03 20:52:57` |
| Reporter | `ph4ntom_rev` |
| Tags | `ARM, elf, Mirai, op-2026-020` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `70bb77f9da093ed4d280cc42e0c6d33f` |
| SHA-1 | `6caa9978307e65e0198739b21daa4122dbebd4cc` |
| SHA-256 | `c899ad5c366f0bf7c602221f040291e1e1ce6bb707491ec99cd29691c63a9ef1` |
| SHA3-384 | `210bd9722ee115695993bb8466c7d57b9fb2bb5acc86ad50a4af7aaf4a21127dcb63178a5fd36e446fad63bcebef5146` |
| TLSH | `T143F20781B8829637C5E423BAABAF058D332577E8D2CF7317D8200B517B45A6F4D63B09` |
| TELFHASH | `t1e4e06800fdb88b5d49e7aa70cc9d06a59503611360724b11cf14dbe0c83f460f70ca5e` |
| SSDEEP | `768:oLaqBknNlqPWNYXJavpqE5tz9gll88joe3TAFfGzVzINOJKB:Iav7q+2EdtzylZoe3TAQzy8KB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_c899ad5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c899ad5c366f0bf7c602221f040291e1e1ce6bb707491ec99cd29691c63a9ef1"
    family = "Mirai"
    file_name = "qtm.arm4"
    file_type = "elf"
    first_seen = "2026-12-03 20:52:57"
  condition:
    hash.sha256(0, filesize) == "c899ad5c366f0bf7c602221f040291e1e1ce6bb707491ec99cd29691c63a9ef1"
}
```

### Sample 59: `d4e02fe32ee35484`

| Field | Value |
|---|---|
| SHA-256 | `d4e02fe32ee3548474fe787ca7852592d77789300b92d539a4372685cc174f2f` |
| Family label | `unknown` |
| File name | `vidar_upx_drop2.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:54` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3bc9521e033245f0aafcbc13847d33e` |
| SHA-1 | `63e0dd64f2e1f9d0e2d88f83d0eaaaddbe48f491` |
| SHA-256 | `d4e02fe32ee3548474fe787ca7852592d77789300b92d539a4372685cc174f2f` |
| SHA3-384 | `1109266b43872800782425a130d4a8bbfc8daedb7d1ae8ced8f637ff3277238d133138b5e8908afb6721a99a23fba718` |
| TLSH | `T1CCE45C15729341D4E536957AE2CBB10BB1F23D69DBA5DE3B06408F4A2AD3220375B3CB` |
| SSDEEP | `12288:CfTUd7q0EoCEnvaDU1YC5p3wOOdrRVyHvNMeNK6cVRuSrLQNdJmDt9CcnU8LDT8b:CfTUlFExEnvaDU1YC5pAOOdrRVyPNMez` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_d4e02fe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4e02fe32ee3548474fe787ca7852592d77789300b92d539a4372685cc174f2f"
    family = "unknown"
    file_name = "vidar_upx_drop2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:54"
  condition:
    hash.sha256(0, filesize) == "d4e02fe32ee3548474fe787ca7852592d77789300b92d539a4372685cc174f2f"
}
```

### Sample 60: `c4d67104b17fdd1c`

| Field | Value |
|---|---|
| SHA-256 | `c4d67104b17fdd1c5608a230e78f85407949b880b857bfeaff8abe16fc95603a` |
| Family label | `unknown` |
| File name | `myc2-agent-linux-sh4` |
| File type | `elf` |
| First seen | `2026-12-03 20:52:51` |
| Reporter | `ph4ntom_rev` |
| Tags | `C2, elf, MyC2, op-2026-020, sh4` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ecce871fb3b821d4792fd5783a9e825b` |
| SHA-1 | `b40f5a0bbe21c77d6318a7d0f657f196a0f69f18` |
| SHA-256 | `c4d67104b17fdd1c5608a230e78f85407949b880b857bfeaff8abe16fc95603a` |
| SHA3-384 | `e54eb35bd3ba7cb1c7ff4791f6ed08f0ff98622372449d5687b8545873f24ead40c64158e8e99be871f07295a38b9277` |
| TLSH | `T1D5B39D70F595ECEBD91009B25024C4710642ADF007E396D5F99EF7EC4BB2E90BA9E3A1` |
| SSDEEP | `3072:/7xxgAYZOWWN5PoFEDWeNioKkXfHyBNJTe:/70AT5O/eNYVe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_c4d67104
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d67104b17fdd1c5608a230e78f85407949b880b857bfeaff8abe16fc95603a"
    family = "unknown"
    file_name = "myc2-agent-linux-sh4"
    file_type = "elf"
    first_seen = "2026-12-03 20:52:51"
  condition:
    hash.sha256(0, filesize) == "c4d67104b17fdd1c5608a230e78f85407949b880b857bfeaff8abe16fc95603a"
}
```

### Sample 61: `4646667c0f5fd7da`

| Field | Value |
|---|---|
| SHA-256 | `4646667c0f5fd7da7e7a9ca004c4f20a3bf31c6db2c0a279e3885d130066b500` |
| Family label | `unknown` |
| File name | `vidar_upx_drop1.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:50` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb21a84743abf5936639495c2c4de0a9` |
| SHA-1 | `cecaccca843778089a5d667adea764ddb96336b0` |
| SHA-256 | `4646667c0f5fd7da7e7a9ca004c4f20a3bf31c6db2c0a279e3885d130066b500` |
| SHA3-384 | `1a11e84785b0cc9b4492a0e852a0b1b14f702d3867538a99feac2da9d83348204258705acf4b0123d77ed66084beb595` |
| TLSH | `T1E9E45C15729741D4E437957AE2CBB10BB1F23D599BA5DE3B06408F8A2AD3220375B3CB` |
| SSDEEP | `12288:CfTUd7q0EoCEnvaDU1YC5p3wOOdrRVyHvNMeNK6cVRuSrLQNdJmDt9CcnU8LDT89:CfTUlFExEnvaDU1YC5pAOOdrRVyPNMeV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_4646667c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4646667c0f5fd7da7e7a9ca004c4f20a3bf31c6db2c0a279e3885d130066b500"
    family = "unknown"
    file_name = "vidar_upx_drop1.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:50"
  condition:
    hash.sha256(0, filesize) == "4646667c0f5fd7da7e7a9ca004c4f20a3bf31c6db2c0a279e3885d130066b500"
}
```

### Sample 62: `a0f1354df11d24d7`

| Field | Value |
|---|---|
| SHA-256 | `a0f1354df11d24d7e5521306769bfde8521b8d16d453d36989e14ffd8b249487` |
| Family label | `WARDENStealer` |
| File name | `ChromeSetup-bz64.32.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:44` |
| Reporter | `ph4ntom_rev` |
| Tags | `Dropper, exe, FakeChrome, InnoSetup, op-2026-020, WARDENStealer, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c03023e3d7755d620631d4839b06baba` |
| SHA-1 | `64a14aa9570ef379eccb80b1aba1a25cb674b292` |
| SHA-256 | `a0f1354df11d24d7e5521306769bfde8521b8d16d453d36989e14ffd8b249487` |
| SHA3-384 | `e290392164f9bdaea707ff7ead3ea2c5762b57a70b0b1cb3df240a237dd67dbda0065629ee45b44dfab3912d98fd4cfb` |
| IMPHASH | `efd455830ba918de67076b7c65d86586` |
| TLSH | `T179273323F2CB613BF06D89364A66D163183BBE61A9028C538BFC745ECE265D11D3E653` |
| SSDEEP | `393216:O1sx25OgC7vKPTcbVeHCusgXu2GFOJ/oSwLp8wXzqVjw11OTyS7sCzI:SAgCrZn3eJwpN8weg3So7` |
| ICON-DHASH | `5050d270cccc82ae` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_062_a0f1354d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0f1354df11d24d7e5521306769bfde8521b8d16d453d36989e14ffd8b249487"
    family = "WARDENStealer"
    file_name = "ChromeSetup-bz64.32.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:44"
  condition:
    hash.sha256(0, filesize) == "a0f1354df11d24d7e5521306769bfde8521b8d16d453d36989e14ffd8b249487"
}
```

### Sample 63: `f27a0b79b75ec58f`

| Field | Value |
|---|---|
| SHA-256 | `f27a0b79b75ec58fc45576d9811141cced61f3df833dc244e8c4523cd7addfad` |
| Family label | `WARDENStealer` |
| File name | `ChromeSetup-cn64.32.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:35` |
| Reporter | `ph4ntom_rev` |
| Tags | `Dropper, exe, FakeChrome, InnoSetup, op-2026-020, WARDENStealer, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0528d1a3532c5a1ed4c5ee3925cca16a` |
| SHA-1 | `7959b8a6272e368e0cae11e02675cee46ff2346d` |
| SHA-256 | `f27a0b79b75ec58fc45576d9811141cced61f3df833dc244e8c4523cd7addfad` |
| SHA3-384 | `cb1bd82a902da77d8a991187e1c681e5760ae064dc3c51461fa51935490792a51107faaf8b83012157e7a573d64ea5f9` |
| IMPHASH | `efd455830ba918de67076b7c65d86586` |
| TLSH | `T1D4173313E2CB653FF06D4A364D76D256943BBA61A5124CA297FC389DCF2A0D40D3E683` |
| SSDEEP | `393216:OwpFS9lL6qe/Q8LN65J6/hKXm+rxaRN/MHOLHiweDyS7sCzx:56lLvMQp6sm+rxmyu+fuSoq` |
| ICON-DHASH | `5050d270cccc82ae` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_063_f27a0b79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f27a0b79b75ec58fc45576d9811141cced61f3df833dc244e8c4523cd7addfad"
    family = "WARDENStealer"
    file_name = "ChromeSetup-cn64.32.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:35"
  condition:
    hash.sha256(0, filesize) == "f27a0b79b75ec58fc45576d9811141cced61f3df833dc244e8c4523cd7addfad"
}
```

### Sample 64: `3e50395a6035f6e4`

| Field | Value |
|---|---|
| SHA-256 | `3e50395a6035f6e4045c2b12f1a656a7ac217d78e9338048094b034b71ed8dcc` |
| Family label | `WARDENStealer` |
| File name | `ChromeSetup-zz64.32.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:26` |
| Reporter | `ph4ntom_rev` |
| Tags | `Dropper, exe, FakeChrome, InnoSetup, op-2026-020, WARDENStealer, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc0b543ecd14a8eb46c9bb4d0df54da6` |
| SHA-1 | `e98548395aa092024534c89091128099e0425d10` |
| SHA-256 | `3e50395a6035f6e4045c2b12f1a656a7ac217d78e9338048094b034b71ed8dcc` |
| SHA3-384 | `57f598174c067b0a72fee18cc45ea608aefa1375e595c81661da4df67c2471973748abdeaabe463e6d873f25b43a8c1e` |
| IMPHASH | `efd455830ba918de67076b7c65d86586` |
| TLSH | `T14B173323F3CBA63BE06996364973D126403BBE6165128C6A57EC389CCF251E51E3F607` |
| SSDEEP | `393216:OlKlbR+PVdqT1tESUiMUdSOjep4uE+vyS7sCzz:NdR+PIV3MuSOjeWuTKSok` |
| ICON-DHASH | `5050d270cccc82ae` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_064_3e50395a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e50395a6035f6e4045c2b12f1a656a7ac217d78e9338048094b034b71ed8dcc"
    family = "WARDENStealer"
    file_name = "ChromeSetup-zz64.32.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:26"
  condition:
    hash.sha256(0, filesize) == "3e50395a6035f6e4045c2b12f1a656a7ac217d78e9338048094b034b71ed8dcc"
}
```

### Sample 65: `bb9fefb1dce85e94`

| Field | Value |
|---|---|
| SHA-256 | `bb9fefb1dce85e94d5b60cc8ef58fa267642b0b9cd38521159585c8fcda2caee` |
| Family label | `unknown` |
| File name | `RegistryWindow.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:17` |
| Reporter | `ph4ntom_rev` |
| Tags | `CartaStrap, Discord, exe, op-2026-020, Stealer, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92fba84fbf1687f30f34f62cfcb6c558` |
| SHA-1 | `e9b5c7f1ef60d45d49923825d3d758859bea740c` |
| SHA-256 | `bb9fefb1dce85e94d5b60cc8ef58fa267642b0b9cd38521159585c8fcda2caee` |
| SHA3-384 | `310ec9a2bf6618f7a3b35722c6ca14afaf5788d21a7ce86c7c94a4980a96babcab60337d7ac29eb0ff5c9b6245da6c09` |
| IMPHASH | `6902169a6920a46e72966644c327841a` |
| TLSH | `T166659D4BE37900EDD1A7C279CA064617EBB2740513249BDB67D0CA6A3F13FE15A7A720` |
| SSDEEP | `24576:2O/1Ms+w2A+bRFBdS6FdWZhF/MgtniG5wtJDZ/LejvUx/edtnV56c:1MwFORfdS6FdWZnMgtniG5IJD5LKZdtV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_bb9fefb1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9fefb1dce85e94d5b60cc8ef58fa267642b0b9cd38521159585c8fcda2caee"
    family = "unknown"
    file_name = "RegistryWindow.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:17"
  condition:
    hash.sha256(0, filesize) == "bb9fefb1dce85e94d5b60cc8ef58fa267642b0b9cd38521159585c8fcda2caee"
}
```

### Sample 66: `6846e5a86cb68f7b`

| Field | Value |
|---|---|
| SHA-256 | `6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a` |
| Family label | `unknown` |
| File name | `Explorer.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:09` |
| Reporter | `ph4ntom_rev` |
| Tags | `CryptoMiner, exe, MoneroMiner, x86-64, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8def73d75b073bb8c2d9f5945bcacef` |
| SHA-1 | `84a2069cea1b5639f85710ff3e43703a49aae45b` |
| SHA-256 | `6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a` |
| SHA3-384 | `7450d7ea608a1c7b978b993c77b2b9a3ee0cfdfc318d4eeb63331ef0a9254312073e87f6bd9180b558cbadc87af2b8ce` |
| IMPHASH | `612077e781163adfbabaade0c14ba5ff` |
| TLSH | `T181D47C59A6A400F9D1B7D178CA934523FA72BC4543719AEF13D09AA71F236E09F3EB10` |
| SSDEEP | `6144:v8Ghui6Fzh58qdSmAAxYfpk1otyk8BtPhc1+C6nMmSQzBMlbXR/D9AkxaD7hqkn3:v4hSmAMGteW14ZByXRLRAnc9s` |
| ICON-DHASH | `b485f00b2b333333` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_6846e5a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a"
    family = "unknown"
    file_name = "Explorer.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:09"
  condition:
    hash.sha256(0, filesize) == "6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a"
}
```

### Sample 67: `6a2dd0d449860802`

| Field | Value |
|---|---|
| SHA-256 | `6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4` |
| Family label | `unknown` |
| File name | `cartastrap.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:52:02` |
| Reporter | `ph4ntom_rev` |
| Tags | `CartaStrap, Dropper, exe, op-2026-020, Stealer, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `da4509cdb2121218fc99dd87b3c4eb30` |
| SHA-1 | `368fe8895f6002832812659a5a754a3ff2cc5ca9` |
| SHA-256 | `6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4` |
| SHA3-384 | `3e0ad6e7c9915073a3d4b4e21c05a08a29266d94af5bf6daa0fd09509ce8d8dafe454d026a17ab24a8727e4eecda514d` |
| IMPHASH | `7b65ee2f7d78492173a27c56b7695215` |
| TLSH | `T19CD58E1AA77901E9D063C178CA478613FBB278481735DBEB1790CB662F17AE19B3E710` |
| SSDEEP | `49152:T5qqL+O5Kz9OJsErg/0Q7fKhjA5cMgUNx0w4vZhwLqWnxiMTNQYnsp94eDvjGegq:gb7yhjQ5gyupMTNQYnsp946CZ10` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_6a2dd0d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4"
    family = "unknown"
    file_name = "cartastrap.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:02"
  condition:
    hash.sha256(0, filesize) == "6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4"
}
```

### Sample 68: `7b2c35cdeee6e573`

| Field | Value |
|---|---|
| SHA-256 | `7b2c35cdeee6e5731a3e70f42271885e824db692ee22c7ecbf914de0b7c6eb74` |
| Family label | `unknown` |
| File name | `cartastrap2.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:54` |
| Reporter | `ph4ntom_rev` |
| Tags | `CartaStrap, Discord, exe, op-2026-020, Stealer, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de9db74cc09be9206a07daf7e547192a` |
| SHA-1 | `4d627f062e0841c89c773a2059f783cd095b1c0b` |
| SHA-256 | `7b2c35cdeee6e5731a3e70f42271885e824db692ee22c7ecbf914de0b7c6eb74` |
| SHA3-384 | `51c85cb26c10d27b11882699e0d7f4c7056450951ad08cf32f352f9d23bb164b2a791b1d9ba801175660a0ba64e5dcaa` |
| IMPHASH | `5e1c8bd47f02c618b3ca19b06f7bc911` |
| TLSH | `T157E58E5A677901E9D063C17CCA478613FBB2B84813369BEB1790CB666F135E1AB3E710` |
| SSDEEP | `49152:r7DV2+F5/Ck8ZxHJnGOi7Xfq2h/UaZpg2AtGDplE9MssA0IHvCYPfKNlsLR26hz5:fu/cq2h/342WG7MPfKNlsLR26` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_7b2c35cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b2c35cdeee6e5731a3e70f42271885e824db692ee22c7ecbf914de0b7c6eb74"
    family = "unknown"
    file_name = "cartastrap2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:54"
  condition:
    hash.sha256(0, filesize) == "7b2c35cdeee6e5731a3e70f42271885e824db692ee22c7ecbf914de0b7c6eb74"
}
```

### Sample 69: `75a32b223949d32a`

| Field | Value |
|---|---|
| SHA-256 | `75a32b223949d32aef13e7df81e05c71824a73e9040e89e5ed3a544680e6cf68` |
| Family label | `unknown` |
| File name | `dvanet.dll` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:46` |
| Reporter | `ph4ntom_rev` |
| Tags | `dll, exe, hijackloader, op-2026-020, sideload, unpacked, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c76e720c103fb797ed47ac6ef0b56c8f` |
| SHA-1 | `4aaf33f7df0201a73f8c6d4e208cb9a1bf77f4cf` |
| SHA-256 | `75a32b223949d32aef13e7df81e05c71824a73e9040e89e5ed3a544680e6cf68` |
| SHA3-384 | `3beacaa517f08489bcd905dfc6e957ee66b4ead4052775382d1d8998875c8819e645d5f944e20a199cc84dff354e87cc` |
| IMPHASH | `39723ea16524ab5739502f20e5a4dfeb` |
| TLSH | `T10F556C677F7C809AC1B6C27CD99BCA41F7B2B8544B309BD70990922E2E37BE4597D210` |
| SSDEEP | `24576:tUSQfOjK7qPSn+ZedM3i9tE7X6k3f6lJT6k+:efOj+AnZea+lJT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_75a32b22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75a32b223949d32aef13e7df81e05c71824a73e9040e89e5ed3a544680e6cf68"
    family = "unknown"
    file_name = "dvanet.dll"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:46"
  condition:
    hash.sha256(0, filesize) == "75a32b223949d32aef13e7df81e05c71824a73e9040e89e5ed3a544680e6cf68"
}
```

### Sample 70: `a04658bfb0edbec4`

| Field | Value |
|---|---|
| SHA-256 | `a04658bfb0edbec48f5e285b86f88dd9c950281b0152962b791f6fa3dc6557f4` |
| Family label | `SnappyClient` |
| File name | `hijackloader_snappy_sfx.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:38` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, hijackloader, op-2026-020, sfx, SnappyClient, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d3be5ebdff23b2ecafc4ef898db481b3` |
| SHA-1 | `c91c5759f8c2fcf2a0dae61a5e29c41aad306751` |
| SHA-256 | `a04658bfb0edbec48f5e285b86f88dd9c950281b0152962b791f6fa3dc6557f4` |
| SHA3-384 | `c286deefbc777534c05c4b095b2d9cdf93d65b9efd86f5dc71d4c775c2ff5252def05a37867e94581cb5a8d29860bbec` |
| IMPHASH | `b5a014d7eeb4c2042897567e1288a095` |
| TLSH | `T16C9633047BC832F5FBB4CA729F15E77969F6F234A2446F07658AAE211CC36B056270C2` |
| SSDEEP | `196608:+pHhVP0Z7MfhJ+HdVpyOMTQ9SIBetTV0m3YSEERw6nbrPr:+pHhVIAyLYcSztTV0mIWRw6bP` |
| ICON-DHASH | `c292ecd8f2f6fe1c` |

#### Technical Assessment

- The sample is tracked as `SnappyClient` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SnappyClient_070_a04658bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a04658bfb0edbec48f5e285b86f88dd9c950281b0152962b791f6fa3dc6557f4"
    family = "SnappyClient"
    file_name = "hijackloader_snappy_sfx.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:38"
  condition:
    hash.sha256(0, filesize) == "a04658bfb0edbec48f5e285b86f88dd9c950281b0152962b791f6fa3dc6557f4"
}
```

### Sample 71: `897e73390e048a3e`

| Field | Value |
|---|---|
| SHA-256 | `897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc` |
| Family label | `unknown` |
| File name | `vidar_upx_drop2.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:29` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, op-2026-020, upx, vidar, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d286a3e0fbd8e813bbf5db8a5adc75c8` |
| SHA-1 | `bdfa341916c3225b3c3191a0669e2497bc4be71f` |
| SHA-256 | `897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc` |
| SHA3-384 | `f990da9e5e46528737da911551b063863cfe901795b706a9e39a69435853d75f7a57342b0175803165c90bf9a09434c6` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T1B96423EF2E4AD481FE11143B5D6E6B9B417F2240211805D01DA2875F6EFB4A1D2F2BEE` |
| SSDEEP | `6144:9qtKwmdjTSEc+EgItqLAwpLBO4QJ91bpJR5Ws4oFIYThWTcDuDxzK5ZMwSLHA:e6xunWTAwyb91bHWrxY9JgGZMg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_897e7339
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc"
    family = "unknown"
    file_name = "vidar_upx_drop2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:29"
  condition:
    hash.sha256(0, filesize) == "897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc"
}
```

### Sample 72: `201dcc861676808b`

| Field | Value |
|---|---|
| SHA-256 | `201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b` |
| Family label | `unknown` |
| File name | `vidar_upx_drop1.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:21` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, op-2026-020, upx, vidar, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d2de5c7d9c4ecddb2dbb6d239953d60` |
| SHA-1 | `a9467cc92725ecf89b4529abaad2dff7d8dc7a9b` |
| SHA-256 | `201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b` |
| SHA3-384 | `1ce1abf39b3d3ef84e886ac798e19dfa590b5458c2f613639d112a18f6a0468fdb7af70086be0a192f13ead898857150` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T1876423AE6E46D480FE51183E0CAE575B90BF6280110C05E01D92879F6EFB4D152F6BAE` |
| SSDEEP | `6144:7qtKwmdjTSEc+EgItqLAwpLBO4QJ91bpJR5Ws4oFIYThWTcDuDxzK5ZzXoBM:w6xunWTAwyb91bHWrxY9JgGZH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_201dcc86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b"
    family = "unknown"
    file_name = "vidar_upx_drop1.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:21"
  condition:
    hash.sha256(0, filesize) == "201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b"
}
```

### Sample 73: `5169922a759ad7e2`

| Field | Value |
|---|---|
| SHA-256 | `5169922a759ad7e27f0a0166a04acb53f8264f051011926261ef655f21781df0` |
| Family label | `unknown` |
| File name | `acr_stealer_drop.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:14` |
| Reporter | `ph4ntom_rev` |
| Tags | `acr-stealer, exe, op-2026-020, stealer, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6d1a62e05b5c08a41096c029ef71625d` |
| SHA-1 | `a92d9f717c9fc3b96940d5b7c05f6cc08827c530` |
| SHA-256 | `5169922a759ad7e27f0a0166a04acb53f8264f051011926261ef655f21781df0` |
| SHA3-384 | `7068759112db07365d318493592ebfbec14bd01d5102e497e8fe343db45236527e397400c4a5e6276e698e69d50efefa` |
| IMPHASH | `7ca329f5845933397c89171a9764d0ca` |
| TLSH | `T1AB050193FBC441EEC42BC17886665636B6627C570720AEFF13594B2D1E3AAC09F39B14` |
| SSDEEP | `12288:Q9Ta3Htd362JwJcq9FMT0mN1NFgFkHUF+YLei82ODOoACndMPaFHpTTfnGM1Ex5d:ue3hqaqLMwmrUI2ODJnsIiv9g` |
| ICON-DHASH | `106c9a72729a6c10` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_5169922a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5169922a759ad7e27f0a0166a04acb53f8264f051011926261ef655f21781df0"
    family = "unknown"
    file_name = "acr_stealer_drop.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:14"
  condition:
    hash.sha256(0, filesize) == "5169922a759ad7e27f0a0166a04acb53f8264f051011926261ef655f21781df0"
}
```

### Sample 74: `0135fd9e5384dc37`

| Field | Value |
|---|---|
| SHA-256 | `0135fd9e5384dc37dd0567744c19651369de6045dcb4576e384d979c1a429406` |
| Family label | `unknown` |
| File name | `redline_vxlang_helios228.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:51:06` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, github, op-2026-020, redline, vxlang, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e46df5d661b2d4024fd2e8d126e5be8` |
| SHA-1 | `5a799454885ab152c226766b2b8ed0950f906efe` |
| SHA-256 | `0135fd9e5384dc37dd0567744c19651369de6045dcb4576e384d979c1a429406` |
| SHA3-384 | `ba24106924e59b31b434c89ea1e79d015b9deacf1df7ebcc5e400634114b91afac7ff0b7ef35d353f05d25a6ae3d061b` |
| IMPHASH | `b6198c6c6a8917528dbb84ed2835146a` |
| TLSH | `T15B75BE98AEC9187CE954DF709932A479F27CF7F16D1392636B15324849308BCD62B2F8` |
| SSDEEP | `24576:4WrVgYfgw6f7gebxr6IGj4n7hV46n4cQQUaoYjcJkhAcshjMIStpxmq0+w8Wdq0z:HwwUg5IyKh3ULYHhAbjQmqZwbdAq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_0135fd9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0135fd9e5384dc37dd0567744c19651369de6045dcb4576e384d979c1a429406"
    family = "unknown"
    file_name = "redline_vxlang_helios228.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:06"
  condition:
    hash.sha256(0, filesize) == "0135fd9e5384dc37dd0567744c19651369de6045dcb4576e384d979c1a429406"
}
```

### Sample 75: `a1e4c3ebe72e6530`

| Field | Value |
|---|---|
| SHA-256 | `a1e4c3ebe72e6530f0711de3da8f5a4278b055b6cdb894bf43d7930a4add18d6` |
| Family label | `VenomRAT` |
| File name | `asyncrat_github_stage1.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:50:50` |
| Reporter | `ph4ntom_rev` |
| Tags | `dotnet, exe, github, op-2026-020, venomrat, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c56d146f519d3bc3e6456325d6dd01c` |
| SHA-1 | `a5faf6aec3c4eb4f69923ce51b1a1b2a25fef900` |
| SHA-256 | `a1e4c3ebe72e6530f0711de3da8f5a4278b055b6cdb894bf43d7930a4add18d6` |
| SHA3-384 | `9e34141e13b852b95a258b882e6fceb217bf92cbf7c7d649f3571ca8c7225ff2b41d4cd33491b5c888ea7b64c9e51edf` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C4A56D897650B69EC89BC972C9E51C2CF7B0A07B571BC343A45325EC9E4DA9BCF041A3` |
| SSDEEP | `49152:eNEVtO1U1y1DDDDDD7Llngq7NNMqU0p2Vhk9aXs:eNEVJyZlng4p2V` |
| ICON-DHASH | `2c5c39e4c8510488` |

#### Technical Assessment

- The sample is tracked as `VenomRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VenomRAT_075_a1e4c3eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1e4c3ebe72e6530f0711de3da8f5a4278b055b6cdb894bf43d7930a4add18d6"
    family = "VenomRAT"
    file_name = "asyncrat_github_stage1.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:50:50"
  condition:
    hash.sha256(0, filesize) == "a1e4c3ebe72e6530f0711de3da8f5a4278b055b6cdb894bf43d7930a4add18d6"
}
```

### Sample 76: `dad9ca5a71864aef`

| Field | Value |
|---|---|
| SHA-256 | `dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b` |
| Family label | `unknown` |
| File name | `_runner.pyd` |
| File type | `dll` |
| First seen | `2026-12-03 20:50:41` |
| Reporter | `ph4ntom_rev` |
| Tags | `dll, dotnet, loader, op-2026-020, stealc, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c934588c560a77556027971d7a388122` |
| SHA-1 | `36409057c511ce8d860c698bd7f952e6353ddb4a` |
| SHA-256 | `dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b` |
| SHA3-384 | `6e41b1a3ce357b406ca932e3a2a3eeaf399e59ed0a06c18ae4d597e6276bccf3b7a12d11decaed641e6c0cd41cbef2b9` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T1D3E29A162BFA0209F1F7AB7B59B315125A3EBD5A6C35C65D01AD824D0E33B118872F3B` |
| SSDEEP | `768:thIFwh0XRyDN+z5zg3pCXAnvaEFNKWbM56VTOUQ/8sru/rtTkrirv4Fh0XRyDN+K:thIFVzz5U51nvRfKWAMguddzz5U51nvD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_dad9ca5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b"
    family = "unknown"
    file_name = "_runner.pyd"
    file_type = "dll"
    first_seen = "2026-12-03 20:50:41"
  condition:
    hash.sha256(0, filesize) == "dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b"
}
```

### Sample 77: `c4d37b20005b55af`

| Field | Value |
|---|---|
| SHA-256 | `c4d37b20005b55afce3748337a35dfebc31dd8a06c808849a6c5e74e6b25d03b` |
| Family label | `unknown` |
| File name | `stealc_chrome_abe_stage2.exe` |
| File type | `exe` |
| First seen | `2026-12-03 20:50:32` |
| Reporter | `ph4ntom_rev` |
| Tags | `abe, exe, op-2026-020, stealc, unpacked, win` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e26ee32fefe1cfca2ec8bd0bfc7d4c71` |
| SHA-1 | `0ed361a7118ce2d755a34f368718593ea91eb2d0` |
| SHA-256 | `c4d37b20005b55afce3748337a35dfebc31dd8a06c808849a6c5e74e6b25d03b` |
| SHA3-384 | `321aca6f4f2499a4747372c388c12f655d581a8d15ef2abd31e587f35a1efe9a5bdca3f0aa450e8088f20a510df61250` |
| IMPHASH | `41615d4cdc81fb7aca85aeb440348190` |
| TLSH | `T114B209D36A651AE8EE6A81F4CB378B1FE7B870481161031F87E6D6121B56B11323FF42` |
| SSDEEP | `96:pYxOXd4/izFT5FKT5bBndcd8iJ/i1uyEHeZBdgFAG6mEU+llH+YAt/4:64t4/kF5FKTFB6dc+eDA36mEplHy4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_c4d37b20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d37b20005b55afce3748337a35dfebc31dd8a06c808849a6c5e74e6b25d03b"
    family = "unknown"
    file_name = "stealc_chrome_abe_stage2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:50:32"
  condition:
    hash.sha256(0, filesize) == "c4d37b20005b55afce3748337a35dfebc31dd8a06c808849a6c5e74e6b25d03b"
}
```

### Sample 78: `46cf2f2397bb53b1`

| Field | Value |
|---|---|
| SHA-256 | `46cf2f2397bb53b1fb701228676e878aa7e6fe81c5e19bd96520b58559900fde` |
| Family label | `unknown` |
| File name | `vshell_117_72_112_223_m64_46cf2f2397bb.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:50:23` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9dbb26e7e3c6d48c73a3e6982187307b` |
| SHA-1 | `84bab7401aba4e70ef8708ca7998bda4ce3a6c8f` |
| SHA-256 | `46cf2f2397bb53b1fb701228676e878aa7e6fe81c5e19bd96520b58559900fde` |
| SHA3-384 | `58254fe5899eef6b52036ab20d21882ad27f3550767ac7163b3feb1b7a1e8f22aaeff9a79133d5d04f7901f91b4809fd` |
| TLSH | `T17A764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPeoED4ug/PWQu7fDwQ:3npFK+fLhwBDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_46cf2f23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46cf2f2397bb53b1fb701228676e878aa7e6fe81c5e19bd96520b58559900fde"
    family = "unknown"
    file_name = "vshell_117_72_112_223_m64_46cf2f2397bb.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:50:23"
  condition:
    hash.sha256(0, filesize) == "46cf2f2397bb53b1fb701228676e878aa7e6fe81c5e19bd96520b58559900fde"
}
```

### Sample 79: `303e33eb1f419f57`

| Field | Value |
|---|---|
| SHA-256 | `303e33eb1f419f57f2e05853884a3a521291716ca69234f72abe666e00aedc57` |
| Family label | `unknown` |
| File name | `vshell_182_16_98_88_d64_303e33eb1f41.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:50:14` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e101069d731f31fee1fed8ce76b279bc` |
| SHA-1 | `97fef76e43a42a1f69e8f5e58b6d6f362d1ee965` |
| SHA-256 | `303e33eb1f419f57f2e05853884a3a521291716ca69234f72abe666e00aedc57` |
| SHA3-384 | `b7414e69f909955a12c2dd4076468b470b552534dbce367d9e1b05859ae95ab3456daa56954aaf2b132fb62525bc0ba8` |
| TLSH | `T170762807F89051A8C0ADD17486769263BB70BC985B3067D73B10F6B82F36BD46EBA354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BZFac82aorb/TOvO90d7HjmAFd4A64nsfJIp7ZFNUO4NsrlRcm5IuV1ceB4SYYPH:Jat8uXXtYi7pSMEAM71ozjDfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_303e33eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303e33eb1f419f57f2e05853884a3a521291716ca69234f72abe666e00aedc57"
    family = "unknown"
    file_name = "vshell_182_16_98_88_d64_303e33eb1f41.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:50:14"
  condition:
    hash.sha256(0, filesize) == "303e33eb1f419f57f2e05853884a3a521291716ca69234f72abe666e00aedc57"
}
```

### Sample 80: `d8368e9eda04d386`

| Field | Value |
|---|---|
| SHA-256 | `d8368e9eda04d3866f972d54a39d6241f1e354e228c33e6813cd55d40e77a848` |
| Family label | `unknown` |
| File name | `vshell_182_16_98_88_m64_d8368e9eda04.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:50:05` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49e2f36b1f24bb7d92f83a79cbc89f15` |
| SHA-1 | `8ff71f2d7201791654ef604417d9617234e08fa7` |
| SHA-256 | `d8368e9eda04d3866f972d54a39d6241f1e354e228c33e6813cd55d40e77a848` |
| SHA3-384 | `e252118be68a185a96fb144452a5529aaaeb14582a38ed57d66645ed9027c19455f540e0109a42b4bacc86c79c070a46` |
| TLSH | `T1C3764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPe5ED4ug/PWQu7fDwQ:3npFK+fLhwaDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_d8368e9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8368e9eda04d3866f972d54a39d6241f1e354e228c33e6813cd55d40e77a848"
    family = "unknown"
    file_name = "vshell_182_16_98_88_m64_d8368e9eda04.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:50:05"
  condition:
    hash.sha256(0, filesize) == "d8368e9eda04d3866f972d54a39d6241f1e354e228c33e6813cd55d40e77a848"
}
```

### Sample 81: `70309f1e9e72a44d`

| Field | Value |
|---|---|
| SHA-256 | `70309f1e9e72a44de885f25ad5c6621c562712177640dc3e4c9f4ff08fdd5630` |
| Family label | `unknown` |
| File name | `vshell_45_135_118_214_d64_70309f1e9e72.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:57` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ad08516dbd10e7e837de4ab349e2843` |
| SHA-1 | `31730c160e64f7ec6565a3c6a4b78538a876fa8a` |
| SHA-256 | `70309f1e9e72a44de885f25ad5c6621c562712177640dc3e4c9f4ff08fdd5630` |
| SHA3-384 | `857710bf0ad1c87d8c7d2b2acecd40bb0d13b3e823dff21775de0da1cd5614e3742b156a02fbe5eabf8b4cc1d96f3054` |
| TLSH | `T123762807F89051A8C0ADD17486768263BB70BC985B3067D73B50F6B82F36BD46EBA354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BZFac82aorb/TOvO90d7HjmAFd4A64nsfJIp7ZFNUO4NsrlRcm5IuV1ceB4SYYPC:Jat8uXXtYi7pS5EAM71ozjDfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_70309f1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70309f1e9e72a44de885f25ad5c6621c562712177640dc3e4c9f4ff08fdd5630"
    family = "unknown"
    file_name = "vshell_45_135_118_214_d64_70309f1e9e72.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:57"
  condition:
    hash.sha256(0, filesize) == "70309f1e9e72a44de885f25ad5c6621c562712177640dc3e4c9f4ff08fdd5630"
}
```

### Sample 82: `769820a63a8a1232`

| Field | Value |
|---|---|
| SHA-256 | `769820a63a8a12324bd7291265f2c69c2ba633a7dfc777bb3ab5c2414e3aa8cc` |
| Family label | `unknown` |
| File name | `vshell_45_135_118_214_m64_769820a63a8a.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:49` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ae7db2da803d6c43aefb83adff0de18` |
| SHA-1 | `c2d21b1fcbcc3c9c19b0f65ce358d22a2fae35e0` |
| SHA-256 | `769820a63a8a12324bd7291265f2c69c2ba633a7dfc777bb3ab5c2414e3aa8cc` |
| SHA3-384 | `f2c68e52f62acdeedbcf3c5e4cf458bbbac54b76218960256b69c5cceeb1bdd72bcf01d70d13090751cdc0582315c2b5` |
| TLSH | `T123764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPeCED4ug/PWQu7fDwQ:3npFK+fLhwPDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_769820a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "769820a63a8a12324bd7291265f2c69c2ba633a7dfc777bb3ab5c2414e3aa8cc"
    family = "unknown"
    file_name = "vshell_45_135_118_214_m64_769820a63a8a.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:49"
  condition:
    hash.sha256(0, filesize) == "769820a63a8a12324bd7291265f2c69c2ba633a7dfc777bb3ab5c2414e3aa8cc"
}
```

### Sample 83: `7f3cb5a1c16fef70`

| Field | Value |
|---|---|
| SHA-256 | `7f3cb5a1c16fef708fac9c8d8804f7bf222cfb7162adfd3b700c63323ea123b8` |
| Family label | `unknown` |
| File name | `vshell_60_205_138_103_d64_7f3cb5a1c16f.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:42` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c3defdf73071b6c6f785f2f9bb37c03` |
| SHA-1 | `56e727569132e5d2edb83b828dadda2e60bd3af2` |
| SHA-256 | `7f3cb5a1c16fef708fac9c8d8804f7bf222cfb7162adfd3b700c63323ea123b8` |
| SHA3-384 | `22d681ab1b1b50a45aaff38f52dce6c1f46ded3cc37c7589dbca14517c4c0615ea5aa97d1a3a0ad186cb8263ecf371e9` |
| TLSH | `T1C8763907F89151E8C0AED134CA268266BB70BC990B3067D76B50F7B42F36BD4AE79354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:CYA8ktx5cqpMCrb/TVvO90d7HjmAFd4A64nsfJ3WspARKsALEXREH4ySs/224qrx:dqph/hEYy70AWHEd5S2H2frq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_7f3cb5a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f3cb5a1c16fef708fac9c8d8804f7bf222cfb7162adfd3b700c63323ea123b8"
    family = "unknown"
    file_name = "vshell_60_205_138_103_d64_7f3cb5a1c16f.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:42"
  condition:
    hash.sha256(0, filesize) == "7f3cb5a1c16fef708fac9c8d8804f7bf222cfb7162adfd3b700c63323ea123b8"
}
```

### Sample 84: `1769a76d14a0a7c8`

| Field | Value |
|---|---|
| SHA-256 | `1769a76d14a0a7c83f7fa39085d3f227e843f9a818ba053d54cff55b53bfc36e` |
| Family label | `unknown` |
| File name | `vshell_60_205_138_103_m64_1769a76d14a0.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:34` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64ecc83a0de7ba3238b5c907c8ec0fff` |
| SHA-1 | `7315083533c9fbd995e33fe7dee6446e84b7e01d` |
| SHA-256 | `1769a76d14a0a7c83f7fa39085d3f227e843f9a818ba053d54cff55b53bfc36e` |
| SHA3-384 | `1daf7fb751b38221014aad389986427715d960f089e673e28c03dc7cd420f90c02c5c3295f49cac0c4a84a52247e044f` |
| TLSH | `T194764AD4BC1C6462E9D9B9B43B3643987235EC498F818B277608FB9DADF13548F62360` |
| SSDEEP | `98304:nbSF4t85WslGUBF76kEyHWbVPEAW836TisXh/Pp+QJOft9T6v:WF8859zF76+AVMA4RPY4wT6v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_1769a76d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1769a76d14a0a7c83f7fa39085d3f227e843f9a818ba053d54cff55b53bfc36e"
    family = "unknown"
    file_name = "vshell_60_205_138_103_m64_1769a76d14a0.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:34"
  condition:
    hash.sha256(0, filesize) == "1769a76d14a0a7c83f7fa39085d3f227e843f9a818ba053d54cff55b53bfc36e"
}
```

### Sample 85: `0f70eeb10be24dde`

| Field | Value |
|---|---|
| SHA-256 | `0f70eeb10be24dde71c88774603e2e280df14d418c61b27d4f1c19e348090cba` |
| Family label | `unknown` |
| File name | `vshell_129_204_57_13_d64_0f70eeb10be2.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:26` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `577f276c515c1f570645be7cec669d01` |
| SHA-1 | `b720b7b7696a134cf85e04fe5b70c02d40cacb68` |
| SHA-256 | `0f70eeb10be24dde71c88774603e2e280df14d418c61b27d4f1c19e348090cba` |
| SHA3-384 | `240c7db1352f12aa37457abf6886633eb4c763df0047d526117946cadbc62b93c7b98d59c8f8b5c4665ee14405f67367` |
| TLSH | `T1BC763907F89151E8C0AED134CA268266BB70BC990B3067D76B50F7B42F36BD4AE79354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:CYA8ktx5cqpMCrb/TVvO90d7HjmAFd4A64nsfJ3WspARKsALEXREH4ySs/224qrf:dqph/hEYy70AW9Ed5S2H2frq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_0f70eeb1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f70eeb10be24dde71c88774603e2e280df14d418c61b27d4f1c19e348090cba"
    family = "unknown"
    file_name = "vshell_129_204_57_13_d64_0f70eeb10be2.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:26"
  condition:
    hash.sha256(0, filesize) == "0f70eeb10be24dde71c88774603e2e280df14d418c61b27d4f1c19e348090cba"
}
```

### Sample 86: `f5200ae4eff7e9e4`

| Field | Value |
|---|---|
| SHA-256 | `f5200ae4eff7e9e4ea580ff68ae3c752d3e646bc328517c352b31954b28b49d9` |
| Family label | `unknown` |
| File name | `vshell_129_204_57_13_m64_f5200ae4eff7.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:18` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f849f29b32cbdc98df7e64137192f7d9` |
| SHA-1 | `73783ebc6b19c918c950a603ad56654b201d62c5` |
| SHA-256 | `f5200ae4eff7e9e4ea580ff68ae3c752d3e646bc328517c352b31954b28b49d9` |
| SHA3-384 | `9674c1fd1e9d8ae0ac9fc764cf999703e510b1e77b310e4eded71856dc72e4c5bd3c3384880ebd5028ed57a6ff4d67a7` |
| TLSH | `T1DE764AD4BC1C6462E9D9B9B43B3643987235EC498F818B277608FB9DADF13548F62360` |
| SSDEEP | `98304:nbSF4t85WslGUBF76kEyHWbVREAW836TisXh/Pp+QJOft9T6v:WF8859zF76+AVyA4RPY4wT6v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_f5200ae4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5200ae4eff7e9e4ea580ff68ae3c752d3e646bc328517c352b31954b28b49d9"
    family = "unknown"
    file_name = "vshell_129_204_57_13_m64_f5200ae4eff7.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:18"
  condition:
    hash.sha256(0, filesize) == "f5200ae4eff7e9e4ea580ff68ae3c752d3e646bc328517c352b31954b28b49d9"
}
```

### Sample 87: `4e28d6122c0abb7c`

| Field | Value |
|---|---|
| SHA-256 | `4e28d6122c0abb7c3dda774d7f7d2a51ad1aab6912367b29fd3d33e78afcbd50` |
| Family label | `unknown` |
| File name | `vshell_119_42_148_189_d64_4e28d6122c0a.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:09` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f91e5b2d31c0fae610842f113c6a4bd` |
| SHA-1 | `e0b99cfe0e83325e8497d97682e4d8e8f40f522e` |
| SHA-256 | `4e28d6122c0abb7c3dda774d7f7d2a51ad1aab6912367b29fd3d33e78afcbd50` |
| SHA3-384 | `dcacfe0990daf85c57b747a1964cf22aa53d048199cc0cba126837d48d26da4955d7d52bcc6843cc09da478c0cfd52c8` |
| TLSH | `T112762807F89051A8C0ADD17486769263BB70BC985B3067D73B10F6B82F36BD46EBA354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BZFac82aorb/TOvO90d7HjmAFd4A64nsfJIp7ZFNUO4NsrlRcm5IuV1ceB4SYYP3:Jat8uXXtYi7pSZCEAM71ozjDfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_4e28d612
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e28d6122c0abb7c3dda774d7f7d2a51ad1aab6912367b29fd3d33e78afcbd50"
    family = "unknown"
    file_name = "vshell_119_42_148_189_d64_4e28d6122c0a.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:09"
  condition:
    hash.sha256(0, filesize) == "4e28d6122c0abb7c3dda774d7f7d2a51ad1aab6912367b29fd3d33e78afcbd50"
}
```

### Sample 88: `5134890846581b73`

| Field | Value |
|---|---|
| SHA-256 | `5134890846581b73224fd05ccc5a1e37c5acb275878d4f72d6e2943b0e5af666` |
| Family label | `unknown` |
| File name | `vshell_119_42_148_189_m64_513489084658.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:49:01` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0cf2a76609a2ab180ca6b26352f22eba` |
| SHA-1 | `d3b914f822694fb465e2abc7849590ee2f95c910` |
| SHA-256 | `5134890846581b73224fd05ccc5a1e37c5acb275878d4f72d6e2943b0e5af666` |
| SHA3-384 | `32979623ce4271c4b85fdec128547d72db5b19fe754e7aba67805039f828c69ad2e6e418e43c41c798ac138f7b0a522f` |
| TLSH | `T140764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPe8uED4ug/PWQu7fDwQ:3npFK+fLhw8LDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_51348908
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5134890846581b73224fd05ccc5a1e37c5acb275878d4f72d6e2943b0e5af666"
    family = "unknown"
    file_name = "vshell_119_42_148_189_m64_513489084658.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:01"
  condition:
    hash.sha256(0, filesize) == "5134890846581b73224fd05ccc5a1e37c5acb275878d4f72d6e2943b0e5af666"
}
```

### Sample 89: `79003cd54e1c04bf`

| Field | Value |
|---|---|
| SHA-256 | `79003cd54e1c04bf4556d6d2e72bc4e17795317e2683f1b557b511e2c557cef4` |
| Family label | `unknown` |
| File name | `vshell_119_42_148_186_d64_79003cd54e1c.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:52` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c2ea4c1bec8a349526b87105d6c54771` |
| SHA-1 | `b83ab300fc652ec2045cbff4c3fae9d91ae8f76a` |
| SHA-256 | `79003cd54e1c04bf4556d6d2e72bc4e17795317e2683f1b557b511e2c557cef4` |
| SHA3-384 | `0c9630d769d9d072abc4d61544277a70284649e925c93c8ac7ace31ec105ca793e914ef3a1f5baff8690988fe3db8891` |
| TLSH | `T1C4762807F89051A8C0ADD17486769263BB70BC985B3067D73B10F6B82F36BD46EBA354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BZFac82aorb/TOvO90d7HjmAFd4A64nsfJIp7ZFNUO4NsrlRcm5IuV1ceB4SYYPI:Jat8uXXtYi7pSXEAM71ozjDfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_79003cd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79003cd54e1c04bf4556d6d2e72bc4e17795317e2683f1b557b511e2c557cef4"
    family = "unknown"
    file_name = "vshell_119_42_148_186_d64_79003cd54e1c.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:52"
  condition:
    hash.sha256(0, filesize) == "79003cd54e1c04bf4556d6d2e72bc4e17795317e2683f1b557b511e2c557cef4"
}
```

### Sample 90: `b51a8d03b414ba3c`

| Field | Value |
|---|---|
| SHA-256 | `b51a8d03b414ba3cd3f65a8285115d79621a1be0a1ae55e432325a56f7eaba52` |
| Family label | `unknown` |
| File name | `vshell_119_42_148_186_m64_b51a8d03b414.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:44` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e15e8e4905f231ed71e8a4991cbf4a08` |
| SHA-1 | `6733d80a24668e0aad25f4c4f82c4826a765d3e9` |
| SHA-256 | `b51a8d03b414ba3cd3f65a8285115d79621a1be0a1ae55e432325a56f7eaba52` |
| SHA3-384 | `a9dd3c96a140b76af31ae7d621c52cc82384ae1cea9f940f692e1812ffddfb1039c47f644de9516abe8fd0c4ac074283` |
| TLSH | `T1F7764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPeUED4ug/PWQu7fDwQ:3npFK+fLhwtDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_b51a8d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b51a8d03b414ba3cd3f65a8285115d79621a1be0a1ae55e432325a56f7eaba52"
    family = "unknown"
    file_name = "vshell_119_42_148_186_m64_b51a8d03b414.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:44"
  condition:
    hash.sha256(0, filesize) == "b51a8d03b414ba3cd3f65a8285115d79621a1be0a1ae55e432325a56f7eaba52"
}
```

### Sample 91: `3800b9255dfb4ec0`

| Field | Value |
|---|---|
| SHA-256 | `3800b9255dfb4ec0a1083d91497e139fc225a51f53561f17aa999845ee218ca6` |
| Family label | `unknown` |
| File name | `vshell_182_16_98_88_d64_3800b9255dfb.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:36` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `140c35c47dca7e6053d1e6e67cdc9077` |
| SHA-1 | `40b3aa96109a00b0d712e800f332cc4e67223003` |
| SHA-256 | `3800b9255dfb4ec0a1083d91497e139fc225a51f53561f17aa999845ee218ca6` |
| SHA3-384 | `a89a1dbb01cdcc9c941618a338a2981dff92d7c142545318e48c8f442eacb8bf4c9a2f377ebdbb624db21690facb2466` |
| TLSH | `T1B1762807F89051A8C0ADD17486769263BB70BC985B3067D73B10F6B82F36BD46EBA354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BZFac82aorb/TOvO90d7HjmAFd4A64nsfJIp7ZFNUO4NsrlRcm5IuV1ceB4SYYPg:Jat8uXXtYi7pSHEAM71ozjDfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_3800b925
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3800b9255dfb4ec0a1083d91497e139fc225a51f53561f17aa999845ee218ca6"
    family = "unknown"
    file_name = "vshell_182_16_98_88_d64_3800b9255dfb.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:36"
  condition:
    hash.sha256(0, filesize) == "3800b9255dfb4ec0a1083d91497e139fc225a51f53561f17aa999845ee218ca6"
}
```

### Sample 92: `21b1233f0e2f3a93`

| Field | Value |
|---|---|
| SHA-256 | `21b1233f0e2f3a937613e49fb64d57b44d7b27295c6eef2b388a5d0aff05d209` |
| Family label | `unknown` |
| File name | `vshell_182_16_98_88_m64_21b1233f0e2f.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:28` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f65c7b4ed251c40bc9378405581aa36b` |
| SHA-1 | `257b1a27807ad8ecd21750dc76b34a3191dcc41e` |
| SHA-256 | `21b1233f0e2f3a937613e49fb64d57b44d7b27295c6eef2b388a5d0aff05d209` |
| SHA3-384 | `442722a63aa968d162f31b5f36a4a2bb6ceec01ad8368715a5cfd58da723ca405d7705f408dc6c8cb4801ab4d4a764ef` |
| TLSH | `T10F764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPe0ED4ug/PWQu7fDwQ:3npFK+fLhwNDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_21b1233f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "21b1233f0e2f3a937613e49fb64d57b44d7b27295c6eef2b388a5d0aff05d209"
    family = "unknown"
    file_name = "vshell_182_16_98_88_m64_21b1233f0e2f.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:28"
  condition:
    hash.sha256(0, filesize) == "21b1233f0e2f3a937613e49fb64d57b44d7b27295c6eef2b388a5d0aff05d209"
}
```

### Sample 93: `b30e19403751947d`

| Field | Value |
|---|---|
| SHA-256 | `b30e19403751947dc6dde5936fd269ebe76dd241adc87f23e350bb26776fa334` |
| Family label | `unknown` |
| File name | `vshell_119_42_148_187_d64_b30e19403751.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:20` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81a52c83f7817e8107938602626f69f8` |
| SHA-1 | `8a899126bda80c2722bc9532084d81b6511c1d15` |
| SHA-256 | `b30e19403751947dc6dde5936fd269ebe76dd241adc87f23e350bb26776fa334` |
| SHA3-384 | `1625713248366a11742fc4705fbc08f90958791b260afdb076146401d5277c8e487b591736085236b4a5f35f19b3b6dd` |
| TLSH | `T114762807F89051A8C0ADD17486768263BB70BC985B3067D73B50F6B82F36BD46EBA354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BZFac82aorb/TOvO90d7HjmAFd4A64nsfJIp7ZFNUO4NsrlRcm5IuV1ceB4SYYPE:Jat8uXXtYi7pS/EAM71ozjDfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_b30e1940
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b30e19403751947dc6dde5936fd269ebe76dd241adc87f23e350bb26776fa334"
    family = "unknown"
    file_name = "vshell_119_42_148_187_d64_b30e19403751.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:20"
  condition:
    hash.sha256(0, filesize) == "b30e19403751947dc6dde5936fd269ebe76dd241adc87f23e350bb26776fa334"
}
```

### Sample 94: `ccf713937f4af1f0`

| Field | Value |
|---|---|
| SHA-256 | `ccf713937f4af1f0e5b826ad7ac12c95bb6e627b746d1f8ed39695f356d2c05a` |
| Family label | `unknown` |
| File name | `vshell_119_42_148_187_m64_ccf713937f4a.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:12` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9966a3738f630673e6f1155cf31f483f` |
| SHA-1 | `3c24032ab1517f1a53df43f91005b448cb5aa45f` |
| SHA-256 | `ccf713937f4af1f0e5b826ad7ac12c95bb6e627b746d1f8ed39695f356d2c05a` |
| SHA3-384 | `80d1901e5f00f6cc08d295dafbebbf468fddee70a866800e1c71151a786ac57d600be21c9e948bcfc4ae7af747ec4bdd` |
| TLSH | `T11B764BD9BC1CA452E9A8BDB42F7503A47235ED899F41C3236604FB9DADF23548F22760` |
| SSDEEP | `98304:HUMnvBFKZdU3ucLXpjRPegED4ug/PWQu7fDwQ:3npFK+fLhwZDdgmD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_ccf71393
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ccf713937f4af1f0e5b826ad7ac12c95bb6e627b746d1f8ed39695f356d2c05a"
    family = "unknown"
    file_name = "vshell_119_42_148_187_m64_ccf713937f4a.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:12"
  condition:
    hash.sha256(0, filesize) == "ccf713937f4af1f0e5b826ad7ac12c95bb6e627b746d1f8ed39695f356d2c05a"
}
```

### Sample 95: `6c2146a80540a864`

| Field | Value |
|---|---|
| SHA-256 | `6c2146a80540a8642cd4d5e5124093ec59febbb055d8d1ca9b2356d5127d35db` |
| Family label | `unknown` |
| File name | `vshell_103_75_190_47_d64_6c2146a80540.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:48:04` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e642d30278968820f929243227425d01` |
| SHA-1 | `0d8dace5eca059cc15365f9677109f92591073bb` |
| SHA-256 | `6c2146a80540a8642cd4d5e5124093ec59febbb055d8d1ca9b2356d5127d35db` |
| SHA3-384 | `d612e46cdf992120ec567ba39624b03c84ed266edc8050f6d9406076a8e4a36482a973c90c54bcf12b9d496f9d108385` |
| TLSH | `T19C763907F89151E8C0AED134CA268266BB70BC990B3067D76B50F7B42F36BD4AE79354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:CYA8ktx5cqpMCrb/TVvO90d7HjmAFd4A64nsfJ3WspARKsALEXREH4ySs/224qrY:dqph/hEYy70AWeEd5S2H2frq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_6c2146a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c2146a80540a8642cd4d5e5124093ec59febbb055d8d1ca9b2356d5127d35db"
    family = "unknown"
    file_name = "vshell_103_75_190_47_d64_6c2146a80540.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:04"
  condition:
    hash.sha256(0, filesize) == "6c2146a80540a8642cd4d5e5124093ec59febbb055d8d1ca9b2356d5127d35db"
}
```

### Sample 96: `f0144b1823efab8c`

| Field | Value |
|---|---|
| SHA-256 | `f0144b1823efab8cfe9b31816c8287458f1b4fdde2567943729b18a5cd29fe2d` |
| Family label | `unknown` |
| File name | `vshell_103_75_190_47_m64_f0144b1823ef.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:47:56` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0328ae66b0592c3f442fdb9acf0c0cb7` |
| SHA-1 | `1d74b505b0af5d08a27ae041f11a5e107da348fa` |
| SHA-256 | `f0144b1823efab8cfe9b31816c8287458f1b4fdde2567943729b18a5cd29fe2d` |
| SHA3-384 | `1381c4c749110f03fcec53ebf885b985358bc87ac2900ef9a3c7ba44b22506b65bf6f1ba3584c9e896b796ef086166fb` |
| TLSH | `T1BF764AD4BC1C6462E9D9B9B43B3643987235EC498F818B277608FB9DADF13548F62360` |
| SSDEEP | `98304:nbSF4t85WslGUBF76kEyHWbVsEAW836TisXh/Pp+QJOft9T6v:WF8859zF76+AVFA4RPY4wT6v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_f0144b18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0144b1823efab8cfe9b31816c8287458f1b4fdde2567943729b18a5cd29fe2d"
    family = "unknown"
    file_name = "vshell_103_75_190_47_m64_f0144b1823ef.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:56"
  condition:
    hash.sha256(0, filesize) == "f0144b1823efab8cfe9b31816c8287458f1b4fdde2567943729b18a5cd29fe2d"
}
```

### Sample 97: `85e1fbec5e4865cc`

| Field | Value |
|---|---|
| SHA-256 | `85e1fbec5e4865cc19039a79e1abb9a8456d7c22a2874b405ed25bf840b48fdb` |
| Family label | `unknown` |
| File name | `vshell_103_75_190_47_d64_85e1fbec5e48.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:47:48` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e4687a3411cc18c68135f48f20d0f8a` |
| SHA-1 | `a6c4dade3844c9b551716bd7c984a8e9ea461a96` |
| SHA-256 | `85e1fbec5e4865cc19039a79e1abb9a8456d7c22a2874b405ed25bf840b48fdb` |
| SHA3-384 | `fdee29afcd6b3bd64decc3819df48054b324ff058aa9493a814a5c8b5e66d3bf50f6098a303f1087a53f4f659db8cde6` |
| TLSH | `T185763907F89151E8C0AED134CA268266BB70BC990B3067D76B50F7B42F36BD4AE79354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:CYA8ktx5cqpMCrb/TVvO90d7HjmAFd4A64nsfJ3WspARKsALEXREH4ySs/224qrH:dqph/hEYy70AWD1Ed5S2H2frq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_85e1fbec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85e1fbec5e4865cc19039a79e1abb9a8456d7c22a2874b405ed25bf840b48fdb"
    family = "unknown"
    file_name = "vshell_103_75_190_47_d64_85e1fbec5e48.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:48"
  condition:
    hash.sha256(0, filesize) == "85e1fbec5e4865cc19039a79e1abb9a8456d7c22a2874b405ed25bf840b48fdb"
}
```

### Sample 98: `f8a79c0f96223aaf`

| Field | Value |
|---|---|
| SHA-256 | `f8a79c0f96223aaf878245e9c85dbcf0129289e3d7d77fb06e8737dd069cb56e` |
| Family label | `unknown` |
| File name | `vshell_103_75_190_47_m64_f8a79c0f9622.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:47:40` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b7431f2e6e6e35a0efa86518c9db724` |
| SHA-1 | `289fb54c6b001d22832d57c14d6dca9d46dde893` |
| SHA-256 | `f8a79c0f96223aaf878245e9c85dbcf0129289e3d7d77fb06e8737dd069cb56e` |
| SHA3-384 | `92b46c10e1d0e1d200f99295795a0ac9323ea0b5919456541e66da0735d8af776a6ef2a83461319549832d47bb4b1626` |
| TLSH | `T1BE764AD4BC1C6462E9D9B9B43B3643987235EC498F818B277608FB9DADF13548F62360` |
| SSDEEP | `98304:nbSF4t85WslGUBF76kEyHWbV9XEAW836TisXh/Pp+QJOft9T6v:WF8859zF76+AVmA4RPY4wT6v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_f8a79c0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8a79c0f96223aaf878245e9c85dbcf0129289e3d7d77fb06e8737dd069cb56e"
    family = "unknown"
    file_name = "vshell_103_75_190_47_m64_f8a79c0f9622.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:40"
  condition:
    hash.sha256(0, filesize) == "f8a79c0f96223aaf878245e9c85dbcf0129289e3d7d77fb06e8737dd069cb56e"
}
```

### Sample 99: `6c4994b657748a82`

| Field | Value |
|---|---|
| SHA-256 | `6c4994b657748a820679aacadf24d8c41ed3b6bef81a840f40516660b07b46a2` |
| Family label | `unknown` |
| File name | `vshell_182_16_98_83_d64_6c4994b65774.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:47:31` |
| Reporter | `ph4ntom_rev` |
| Tags | `Mach-O, macho, macOS, RAT, VShell, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35a92befe59075c433f6dbc8b0e9c707` |
| SHA-1 | `2d1fbd1dca98e492850db1c7321009d0752d470a` |
| SHA-256 | `6c4994b657748a820679aacadf24d8c41ed3b6bef81a840f40516660b07b46a2` |
| SHA3-384 | `bfa7035f63b4987440cb3ca3f82ef8b4842e6ee117ac81e33c841005a522897337bdd1e7d73049ce361fb77ce530099e` |
| TLSH | `T183763907F89151E8C0AED134CA268266BB70BC990B3067D76B50F7B42F36BD4AE79354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:CYA8ktx5cqpMCrb/TVvO90d7HjmAFd4A64nsfJ3WspARKsALEXREH4ySs/224qr/:dqph/hEYy70AW9Ed5S2H2frq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_6c4994b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c4994b657748a820679aacadf24d8c41ed3b6bef81a840f40516660b07b46a2"
    family = "unknown"
    file_name = "vshell_182_16_98_83_d64_6c4994b65774.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:31"
  condition:
    hash.sha256(0, filesize) == "6c4994b657748a820679aacadf24d8c41ed3b6bef81a840f40516660b07b46a2"
}
```

### Sample 100: `515bdf2c5f15e0b6`

| Field | Value |
|---|---|
| SHA-256 | `515bdf2c5f15e0b6316ab6b79c14fba161239dd35395076085f6cfb101300952` |
| Family label | `unknown` |
| File name | `vshell_182_16_98_83_m64_515bdf2c5f15.macho` |
| File type | `macho` |
| First seen | `2026-12-03 20:47:22` |
| Reporter | `ph4ntom_rev` |
| Tags | `arm64, Mach-O, macho, macOS, RAT, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af5acbc507d76968f69b8fe6e6cfa92c` |
| SHA-1 | `f22bdcc9dd372c12562156838c0a7035277aeafd` |
| SHA-256 | `515bdf2c5f15e0b6316ab6b79c14fba161239dd35395076085f6cfb101300952` |
| SHA3-384 | `be1960aa537f944e62a54823716bd99e8deaa2b474b69def2add86d6a02a50e4a1c064f05a5fa80b555ec85af5db1439` |
| TLSH | `T128764AD4BC1C6462E9D9B9B43B3643987235EC498F818B277608FB9DADF13548F62360` |
| SSDEEP | `98304:nbSF4t85WslGUBF76kEyHWbVREAW836TisXh/Pp+QJOft9T6v:WF8859zF76+AVyA4RPY4wT6v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_515bdf2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "515bdf2c5f15e0b6316ab6b79c14fba161239dd35395076085f6cfb101300952"
    family = "unknown"
    file_name = "vshell_182_16_98_83_m64_515bdf2c5f15.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:22"
  condition:
    hash.sha256(0, filesize) == "515bdf2c5f15e0b6316ab6b79c14fba161239dd35395076085f6cfb101300952"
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
 * Generated: 2026-12-04T01:12:39.615251+00:00
 */

rule MalwareBazaar_Mirai_001_5ccd22b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8"
    family = "Mirai"
    file_name = "5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8"
    file_type = "elf"
    first_seen = "2026-12-04 01:08:38"
  condition:
    hash.sha256(0, filesize) == "5ccd22b32b8cd570daa7b77549f26980f0f26621a013090d57b88668c42bc9d8"
}

rule MalwareBazaar_Prometei_002_80793e3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80793e3e791241736a01e5e607b10ac5b3260d529bf96f11269dd3c2b6ea5241"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 01:06:03"
  condition:
    hash.sha256(0, filesize) == "80793e3e791241736a01e5e607b10ac5b3260d529bf96f11269dd3c2b6ea5241"
}

rule MalwareBazaar_ConnectWise_003_4c5ee2ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9"
    family = "ConnectWise"
    file_name = "4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9.msi"
    file_type = "msi"
    first_seen = "2026-12-04 00:57:40"
  condition:
    hash.sha256(0, filesize) == "4c5ee2ea8c44943818b95f71dd0ec8197c1f5a4e372d5a8a7ea6d7f74b9f41d9"
}

rule MalwareBazaar_unknown_004_fe4a89e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe4a89e3c0bea1936be0366d4f36668b05fcebb8eb0dd29e724021b5dad716bc"
    family = "unknown"
    file_name = "atomic.arm5"
    file_type = "elf"
    first_seen = "2026-12-04 00:57:17"
  condition:
    hash.sha256(0, filesize) == "fe4a89e3c0bea1936be0366d4f36668b05fcebb8eb0dd29e724021b5dad716bc"
}

rule MalwareBazaar_unknown_005_96ba0b70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96ba0b7073ce391403bb91a665d7a3dfb42fdfc99c7c7bb63793026798616103"
    family = "unknown"
    file_name = "atomic.arm5"
    file_type = "elf"
    first_seen = "2026-12-04 00:57:04"
  condition:
    hash.sha256(0, filesize) == "96ba0b7073ce391403bb91a665d7a3dfb42fdfc99c7c7bb63793026798616103"
}

rule MalwareBazaar_unknown_006_eb3d5367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb3d53676ffb09ca6e191658fcdb330bb0767ddac560f324007e1ef6a49f595f"
    family = "unknown"
    file_name = "atomic.aarch64"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:19"
  condition:
    hash.sha256(0, filesize) == "eb3d53676ffb09ca6e191658fcdb330bb0767ddac560f324007e1ef6a49f595f"
}

rule MalwareBazaar_Prometei_007_9906ff1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9906ff1eabfff63cd231d6319ee03b1765a5da6c98296a12319755720c4f0bf6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:09"
  condition:
    hash.sha256(0, filesize) == "9906ff1eabfff63cd231d6319ee03b1765a5da6c98296a12319755720c4f0bf6"
}

rule MalwareBazaar_Prometei_008_9cc1e2ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cc1e2cacd50f2c66baed716fe4c6f7dab88fe2827970c1872f9ea732be2845c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:06"
  condition:
    hash.sha256(0, filesize) == "9cc1e2cacd50f2c66baed716fe4c6f7dab88fe2827970c1872f9ea732be2845c"
}

rule MalwareBazaar_unknown_009_2362c3fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2362c3fdbfd871e40696d0acff88fe940f2b9f871685349be91f59adc4cbfce8"
    family = "unknown"
    file_name = "atomic.aarch64"
    file_type = "elf"
    first_seen = "2026-12-04 00:52:03"
  condition:
    hash.sha256(0, filesize) == "2362c3fdbfd871e40696d0acff88fe940f2b9f871685349be91f59adc4cbfce8"
}

rule MalwareBazaar_unknown_010_8d8183c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d8183c5b4a9745e5656dfb54a8d6f5e5bdd407ef0068be9b3f6f9b525ec83ff"
    family = "unknown"
    file_name = "atomic.x86"
    file_type = "elf"
    first_seen = "2026-12-04 00:45:23"
  condition:
    hash.sha256(0, filesize) == "8d8183c5b4a9745e5656dfb54a8d6f5e5bdd407ef0068be9b3f6f9b525ec83ff"
}

rule MalwareBazaar_unknown_011_87c44139
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87c441399f7c69e9d9076e3f11298adbdbb67cf70e90567a28fbcb485280de18"
    family = "unknown"
    file_name = "atomic.x86"
    file_type = "elf"
    first_seen = "2026-12-04 00:45:04"
  condition:
    hash.sha256(0, filesize) == "87c441399f7c69e9d9076e3f11298adbdbb67cf70e90567a28fbcb485280de18"
}

rule MalwareBazaar_Prometei_012_631f8b34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "631f8b349e51c7d2b4cf657b1e175c1c3d520611c1000cbafa2bc766a3385a2a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:43:04"
  condition:
    hash.sha256(0, filesize) == "631f8b349e51c7d2b4cf657b1e175c1c3d520611c1000cbafa2bc766a3385a2a"
}

rule MalwareBazaar_Prometei_013_9d6907dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d6907dd7d8dfb0fd92714904018fce3270e94e18476a52e4a64dbd0081cd6cb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:42:04"
  condition:
    hash.sha256(0, filesize) == "9d6907dd7d8dfb0fd92714904018fce3270e94e18476a52e4a64dbd0081cd6cb"
}

rule MalwareBazaar_Prometei_014_77aa11e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77aa11e2c33a63319b9707422bb3f4d0629df7cac0bc7b0edb358c49d0af8fca"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:36:07"
  condition:
    hash.sha256(0, filesize) == "77aa11e2c33a63319b9707422bb3f4d0629df7cac0bc7b0edb358c49d0af8fca"
}

rule MalwareBazaar_unknown_015_46b48e42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46b48e42319bb1cbbdc3795f13e1134d63193fbcf812bf1e3f93e49484b8f973"
    family = "unknown"
    file_name = "atomic.mips"
    file_type = "elf"
    first_seen = "2026-12-04 00:36:03"
  condition:
    hash.sha256(0, filesize) == "46b48e42319bb1cbbdc3795f13e1134d63193fbcf812bf1e3f93e49484b8f973"
}

rule MalwareBazaar_Prometei_016_d4c429a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4c429a7e9896cd442f3851c7f6a749319b6b16404a2e59f3f4870894a6168fe"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:33:04"
  condition:
    hash.sha256(0, filesize) == "d4c429a7e9896cd442f3851c7f6a749319b6b16404a2e59f3f4870894a6168fe"
}

rule MalwareBazaar_Mirai_017_75fb4377
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889"
    family = "Mirai"
    file_name = "75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889"
    file_type = "elf"
    first_seen = "2026-12-04 00:31:04"
  condition:
    hash.sha256(0, filesize) == "75fb43773feda413c7c4598404af8f878b895e7f5ee781c0e576280ee0bef889"
}

rule MalwareBazaar_Mirai_018_d7aa1517
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7aa1517d384668cd252b2f6f89edf6e2309b6d47a948a818333188ad0b66d15"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-04 00:27:05"
  condition:
    hash.sha256(0, filesize) == "d7aa1517d384668cd252b2f6f89edf6e2309b6d47a948a818333188ad0b66d15"
}

rule MalwareBazaar_unknown_019_f98adac6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f98adac6490970e60e86939d3b0cc7b5b595007f20f95341cf58422b5ba0f29a"
    family = "unknown"
    file_name = "macho_f98adac64909.bin"
    file_type = "macho"
    first_seen = "2026-12-04 00:26:35"
  condition:
    hash.sha256(0, filesize) == "f98adac6490970e60e86939d3b0cc7b5b595007f20f95341cf58422b5ba0f29a"
}

rule MalwareBazaar_unknown_020_8222fe9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8222fe9ccbbc03ab00f15cd32da814b4bf762e6744d850cb06e1ebdff7d3e216"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:26:06"
  condition:
    hash.sha256(0, filesize) == "8222fe9ccbbc03ab00f15cd32da814b4bf762e6744d850cb06e1ebdff7d3e216"
}

rule MalwareBazaar_unknown_021_468f4356
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61"
    family = "unknown"
    file_name = "468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61.bin"
    file_type = "zip"
    first_seen = "2026-12-04 00:24:53"
  condition:
    hash.sha256(0, filesize) == "468f43560ab6107afe1be29649240295f32c74211734f87a02ba2b8e00fcff61"
}

rule MalwareBazaar_unknown_022_4c914057
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1"
    family = "unknown"
    file_name = "4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1.bin"
    file_type = "zip"
    first_seen = "2026-12-04 00:24:34"
  condition:
    hash.sha256(0, filesize) == "4c9140573dea78d02b74f21416ed1a4e08c3ec7da857a3cb0b59228c834dd7e1"
}

rule MalwareBazaar_unknown_023_3e8824a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e8824a20bc466f4fef8c9e3fad6adfcf9afb094f95a2c341c744532c6c99c3d"
    family = "unknown"
    file_name = "3e8824a20bc466f4.bin"
    file_type = "exe"
    first_seen = "2026-12-04 00:23:57"
  condition:
    hash.sha256(0, filesize) == "3e8824a20bc466f4fef8c9e3fad6adfcf9afb094f95a2c341c744532c6c99c3d"
}

rule MalwareBazaar_Prometei_024_a5e58794
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5e58794d2c01dad0ec006bb74c38986508940546a9be593f4094f0286ee4408"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:23:04"
  condition:
    hash.sha256(0, filesize) == "a5e58794d2c01dad0ec006bb74c38986508940546a9be593f4094f0286ee4408"
}

rule MalwareBazaar_Mirai_025_dda9643a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386"
    family = "Mirai"
    file_name = "dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386"
    file_type = "elf"
    first_seen = "2026-12-04 00:18:16"
  condition:
    hash.sha256(0, filesize) == "dda9643a4c221c38ebd2cb3ca8d9e9c446e9c98e4361ff3358efb8c6a5341386"
}

rule MalwareBazaar_unknown_026_c2346315
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c234631593131db7620ca8cba54e1928946035f0622d188a06c9fa19a0143bfd"
    family = "unknown"
    file_name = "bin"
    file_type = "elf"
    first_seen = "2026-12-04 00:17:07"
  condition:
    hash.sha256(0, filesize) == "c234631593131db7620ca8cba54e1928946035f0622d188a06c9fa19a0143bfd"
}

rule MalwareBazaar_Prometei_027_ee20055d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee20055d360816b58b47a5218317897ff17018034483949a01a74b50677bc782"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-04 00:17:03"
  condition:
    hash.sha256(0, filesize) == "ee20055d360816b58b47a5218317897ff17018034483949a01a74b50677bc782"
}

rule MalwareBazaar_unknown_028_d3b7e589
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3b7e58958bd19e5e874e677906ecc0b97c8df95b93fd1ea3e42c3b045fa5a4c"
    family = "unknown"
    file_name = "REPOS.apk"
    file_type = "apk"
    first_seen = "2026-12-04 00:02:43"
  condition:
    hash.sha256(0, filesize) == "d3b7e58958bd19e5e874e677906ecc0b97c8df95b93fd1ea3e42c3b045fa5a4c"
}

rule MalwareBazaar_unknown_029_dab05c9d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b"
    family = "unknown"
    file_name = "atomic.arm7"
    file_type = "elf"
    first_seen = "2026-12-03 23:57:18"
  condition:
    hash.sha256(0, filesize) == "dab05c9d7ec66718fa363c0c46a17e45b9b7a217846774c2b059390f242eb12b"
}

rule MalwareBazaar_unknown_030_570d2637
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "570d2637f48361956ca155945721555c20d3543e5babbe3072e329449954d1b5"
    family = "unknown"
    file_name = "atomic.arm7"
    file_type = "elf"
    first_seen = "2026-12-03 23:57:03"
  condition:
    hash.sha256(0, filesize) == "570d2637f48361956ca155945721555c20d3543e5babbe3072e329449954d1b5"
}

rule MalwareBazaar_njrat_031_7dd33bdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7dd33bdded7141e8d01faa92b3e81990e15248962816e1e69c60a9c12548f359"
    family = "njrat"
    file_name = "080dd250328a9e9f60e908781277dd7b.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:55:14"
  condition:
    hash.sha256(0, filesize) == "7dd33bdded7141e8d01faa92b3e81990e15248962816e1e69c60a9c12548f359"
}

rule MalwareBazaar_njrat_032_1c055cb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c055cb4b2c68bf447bc84d49bd3a25440b0d7a72ee72ad8803c20fa456f3027"
    family = "njrat"
    file_name = "0792efa394b4525630e3095787583f5a.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:55:09"
  condition:
    hash.sha256(0, filesize) == "1c055cb4b2c68bf447bc84d49bd3a25440b0d7a72ee72ad8803c20fa456f3027"
}

rule MalwareBazaar_unknown_033_88e238a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88e238a253e881dc66dba5bd33f57b7e9e600c6edd28f2df82dafe99a5aba436"
    family = "unknown"
    file_name = "RobloxUpdater.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:54:34"
  condition:
    hash.sha256(0, filesize) == "88e238a253e881dc66dba5bd33f57b7e9e600c6edd28f2df82dafe99a5aba436"
}

rule MalwareBazaar_unknown_034_772dd299
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "772dd2997315e56247638f11367488e249041df5208ad65fdcd91667e6d10ace"
    family = "unknown"
    file_name = "EvilD_conhost_pure.dll"
    file_type = "dll"
    first_seen = "2026-12-03 23:54:31"
  condition:
    hash.sha256(0, filesize) == "772dd2997315e56247638f11367488e249041df5208ad65fdcd91667e6d10ace"
}

rule MalwareBazaar_unknown_035_87e9fdda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87e9fddaedd0a26220c3ff64f0f0361e8553bb95ebd034a8f5d787b4a3c6f087"
    family = "unknown"
    file_name = "credui.dll"
    file_type = "exe"
    first_seen = "2026-12-03 23:54:29"
  condition:
    hash.sha256(0, filesize) == "87e9fddaedd0a26220c3ff64f0f0361e8553bb95ebd034a8f5d787b4a3c6f087"
}

rule MalwareBazaar_unknown_036_b2e36e64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a"
    family = "unknown"
    file_name = "pure_current_direct.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:54:26"
  condition:
    hash.sha256(0, filesize) == "b2e36e648cbbc50c5ceb33e15022cf8e69ac109727dabe542f3ac34345b3252a"
}

rule MalwareBazaar_unknown_037_d1b347bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1b347bd3ce659a96782e869e897a808194921d9901124c79d31371da4e37a2b"
    family = "unknown"
    file_name = "Bruegel_Workshop_Abstracts.lnk"
    file_type = "lnk"
    first_seen = "2026-12-03 23:44:00"
  condition:
    hash.sha256(0, filesize) == "d1b347bd3ce659a96782e869e897a808194921d9901124c79d31371da4e37a2b"
}

rule MalwareBazaar_unknown_038_4aa96bbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4aa96bbc870d85b543188ba28e372fb88d820fdb923fe7cef8078b842d008cac"
    family = "unknown"
    file_name = "TEPCO.apk"
    file_type = "apk"
    first_seen = "2026-12-03 23:36:35"
  condition:
    hash.sha256(0, filesize) == "4aa96bbc870d85b543188ba28e372fb88d820fdb923fe7cef8078b842d008cac"
}

rule MalwareBazaar_MeshAgent_039_37663793
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59"
    family = "MeshAgent"
    file_name = "Yandexchrome.exe"
    file_type = "exe"
    first_seen = "2026-12-03 23:32:58"
  condition:
    hash.sha256(0, filesize) == "37663793a968859b501b1b28191f1027f7f8b20e33623e9ab11254b5d2d28f59"
}

rule MalwareBazaar_unknown_040_36b0a868
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14"
    family = "unknown"
    file_name = "36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14.bin"
    file_type = "zip"
    first_seen = "2026-12-03 23:21:45"
  condition:
    hash.sha256(0, filesize) == "36b0a8685d6dbf0b594d31385013520e423eae728b3a8c0970111ebc56ef1a14"
}

rule MalwareBazaar_unknown_041_389ca62c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6"
    family = "unknown"
    file_name = "389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6.bin"
    file_type = "zip"
    first_seen = "2026-12-03 23:21:26"
  condition:
    hash.sha256(0, filesize) == "389ca62ccac3ccea1484a79fffe9f8a8c4cede11a87d7d52e80d48da2344a6a6"
}

rule MalwareBazaar_unknown_042_29f8fc3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29f8fc3a8ee34ff7050646cf19924f955280d1b8175340ec709684ea909753ca"
    family = "unknown"
    file_name = "Fpmls_standalone.msi"
    file_type = "msi"
    first_seen = "2026-12-03 22:25:19"
  condition:
    hash.sha256(0, filesize) == "29f8fc3a8ee34ff7050646cf19924f955280d1b8175340ec709684ea909753ca"
}

rule MalwareBazaar_unknown_043_a41810fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a"
    family = "unknown"
    file_name = "a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a.bin"
    file_type = "zip"
    first_seen = "2026-12-03 22:23:15"
  condition:
    hash.sha256(0, filesize) == "a41810fb675839e2ff8b5d4336dc84dc64db2936365189a031adb0fec022123a"
}

rule MalwareBazaar_unknown_044_f5f7d092
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c"
    family = "unknown"
    file_name = "f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c.bin"
    file_type = "zip"
    first_seen = "2026-12-03 22:22:56"
  condition:
    hash.sha256(0, filesize) == "f5f7d092ed6ea68984673dc567dea3f71e98ed5586a454ee2f009ed97eac8c2c"
}

rule MalwareBazaar_unknown_045_235ffa3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f"
    family = "unknown"
    file_name = "235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f.bin"
    file_type = "zip"
    first_seen = "2026-12-03 22:22:35"
  condition:
    hash.sha256(0, filesize) == "235ffa3aff7342a16921bc984a47655ca2042b5b84cddebbf049d901c876a58f"
}

rule MalwareBazaar_unknown_046_1a87bd59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a87bd5904bf9321c7a8ebe076bf6894decf554c9f31dc83662e49572e9bb6da"
    family = "unknown"
    file_name = "t.bat"
    file_type = "bat"
    first_seen = "2026-12-03 22:21:12"
  condition:
    hash.sha256(0, filesize) == "1a87bd5904bf9321c7a8ebe076bf6894decf554c9f31dc83662e49572e9bb6da"
}

rule MalwareBazaar_unknown_047_3053d88b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316"
    family = "unknown"
    file_name = "nzr.sh"
    file_type = "sh"
    first_seen = "2026-12-03 21:37:12"
  condition:
    hash.sha256(0, filesize) == "3053d88b23ff828fe851007749ededecbd501236565dad42ff7f179b76010316"
}

rule MalwareBazaar_unknown_048_f02eb762
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85"
    family = "unknown"
    file_name = "f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85.bin"
    file_type = "zip"
    first_seen = "2026-12-03 21:26:47"
  condition:
    hash.sha256(0, filesize) == "f02eb7621ec2609def2f9fde3036bbead897da490f50f94916bdb72fa5c71c85"
}

rule MalwareBazaar_unknown_049_2a8389bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0"
    family = "unknown"
    file_name = "2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0.bin"
    file_type = "zip"
    first_seen = "2026-12-03 21:26:27"
  condition:
    hash.sha256(0, filesize) == "2a8389bd783adbc3765843a907e088ace838a1f88ad270612e99253db4c86bd0"
}

rule MalwareBazaar_Mirai_050_5ab565ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-03 20:59:11"
  condition:
    hash.sha256(0, filesize) == "5ab565ab4e4eae7a899a764ad2f7d696d099573a8a3f2ca344b1068dd3cae19d"
}

rule MalwareBazaar_Prometei_051_8bb7e0e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bb7e0e020cbc489cc6538d429924bfb97c0d634b496c192b5f57bb9b4790e1d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-03 20:56:04"
  condition:
    hash.sha256(0, filesize) == "8bb7e0e020cbc489cc6538d429924bfb97c0d634b496c192b5f57bb9b4790e1d"
}

rule MalwareBazaar_VenomRAT_052_cdc9470d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdc9470dcad09f97ed4845b5f4a7dadfc011fd9ff57a4087d234ccf4f12ed778"
    family = "VenomRAT"
    file_name = "VenomRAT_v6.0.3_stage2_cdc9470dcad0.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:53:35"
  condition:
    hash.sha256(0, filesize) == "cdc9470dcad09f97ed4845b5f4a7dadfc011fd9ff57a4087d234ccf4f12ed778"
}

rule MalwareBazaar_Mirai_053_31402fe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31402fe3c636fcea4d24cc48d23ec353acab6c43fbdb8326d823f685a302897e"
    family = "Mirai"
    file_name = "main_ppc"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:28"
  condition:
    hash.sha256(0, filesize) == "31402fe3c636fcea4d24cc48d23ec353acab6c43fbdb8326d823f685a302897e"
}

rule MalwareBazaar_Mirai_054_9209db77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9209db77ca7ae23ba8803168c21a3e9b11187302207db4658d97a4d0f38ab79c"
    family = "Mirai"
    file_name = "qtm.sh4"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:22"
  condition:
    hash.sha256(0, filesize) == "9209db77ca7ae23ba8803168c21a3e9b11187302207db4658d97a4d0f38ab79c"
}

rule MalwareBazaar_Mirai_055_173c1133
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "173c1133ad0daf653b043eff9b062835910c4a340198cfbf774c87c38c593eab"
    family = "Mirai"
    file_name = "main_x86"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:16"
  condition:
    hash.sha256(0, filesize) == "173c1133ad0daf653b043eff9b062835910c4a340198cfbf774c87c38c593eab"
}

rule MalwareBazaar_Mirai_056_aa5e82fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa5e82fc53e939c6cd98e5b04662a508e4b58967071d831bf6add50049871b0c"
    family = "Mirai"
    file_name = "qtm.arm5"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:10"
  condition:
    hash.sha256(0, filesize) == "aa5e82fc53e939c6cd98e5b04662a508e4b58967071d831bf6add50049871b0c"
}

rule MalwareBazaar_Mirai_057_f73e258b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f73e258b04cc575390b9d13bb6560f08a0c33ed2e85d278090586b1c2dd9e010"
    family = "Mirai"
    file_name = "qtm.arm6"
    file_type = "elf"
    first_seen = "2026-12-03 20:53:04"
  condition:
    hash.sha256(0, filesize) == "f73e258b04cc575390b9d13bb6560f08a0c33ed2e85d278090586b1c2dd9e010"
}

rule MalwareBazaar_Mirai_058_c899ad5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c899ad5c366f0bf7c602221f040291e1e1ce6bb707491ec99cd29691c63a9ef1"
    family = "Mirai"
    file_name = "qtm.arm4"
    file_type = "elf"
    first_seen = "2026-12-03 20:52:57"
  condition:
    hash.sha256(0, filesize) == "c899ad5c366f0bf7c602221f040291e1e1ce6bb707491ec99cd29691c63a9ef1"
}

rule MalwareBazaar_unknown_059_d4e02fe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4e02fe32ee3548474fe787ca7852592d77789300b92d539a4372685cc174f2f"
    family = "unknown"
    file_name = "vidar_upx_drop2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:54"
  condition:
    hash.sha256(0, filesize) == "d4e02fe32ee3548474fe787ca7852592d77789300b92d539a4372685cc174f2f"
}

rule MalwareBazaar_unknown_060_c4d67104
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d67104b17fdd1c5608a230e78f85407949b880b857bfeaff8abe16fc95603a"
    family = "unknown"
    file_name = "myc2-agent-linux-sh4"
    file_type = "elf"
    first_seen = "2026-12-03 20:52:51"
  condition:
    hash.sha256(0, filesize) == "c4d67104b17fdd1c5608a230e78f85407949b880b857bfeaff8abe16fc95603a"
}

rule MalwareBazaar_unknown_061_4646667c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4646667c0f5fd7da7e7a9ca004c4f20a3bf31c6db2c0a279e3885d130066b500"
    family = "unknown"
    file_name = "vidar_upx_drop1.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:50"
  condition:
    hash.sha256(0, filesize) == "4646667c0f5fd7da7e7a9ca004c4f20a3bf31c6db2c0a279e3885d130066b500"
}

rule MalwareBazaar_WARDENStealer_062_a0f1354d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0f1354df11d24d7e5521306769bfde8521b8d16d453d36989e14ffd8b249487"
    family = "WARDENStealer"
    file_name = "ChromeSetup-bz64.32.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:44"
  condition:
    hash.sha256(0, filesize) == "a0f1354df11d24d7e5521306769bfde8521b8d16d453d36989e14ffd8b249487"
}

rule MalwareBazaar_WARDENStealer_063_f27a0b79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f27a0b79b75ec58fc45576d9811141cced61f3df833dc244e8c4523cd7addfad"
    family = "WARDENStealer"
    file_name = "ChromeSetup-cn64.32.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:35"
  condition:
    hash.sha256(0, filesize) == "f27a0b79b75ec58fc45576d9811141cced61f3df833dc244e8c4523cd7addfad"
}

rule MalwareBazaar_WARDENStealer_064_3e50395a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e50395a6035f6e4045c2b12f1a656a7ac217d78e9338048094b034b71ed8dcc"
    family = "WARDENStealer"
    file_name = "ChromeSetup-zz64.32.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:26"
  condition:
    hash.sha256(0, filesize) == "3e50395a6035f6e4045c2b12f1a656a7ac217d78e9338048094b034b71ed8dcc"
}

rule MalwareBazaar_unknown_065_bb9fefb1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9fefb1dce85e94d5b60cc8ef58fa267642b0b9cd38521159585c8fcda2caee"
    family = "unknown"
    file_name = "RegistryWindow.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:17"
  condition:
    hash.sha256(0, filesize) == "bb9fefb1dce85e94d5b60cc8ef58fa267642b0b9cd38521159585c8fcda2caee"
}

rule MalwareBazaar_unknown_066_6846e5a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a"
    family = "unknown"
    file_name = "Explorer.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:09"
  condition:
    hash.sha256(0, filesize) == "6846e5a86cb68f7b8d72f9ea9e5e89344ced6be5d3dad30c0c5652bb1901ae1a"
}

rule MalwareBazaar_unknown_067_6a2dd0d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4"
    family = "unknown"
    file_name = "cartastrap.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:52:02"
  condition:
    hash.sha256(0, filesize) == "6a2dd0d449860802c3b67c9ad4b409d193e336cb3311568f68897e549b20c2f4"
}

rule MalwareBazaar_unknown_068_7b2c35cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b2c35cdeee6e5731a3e70f42271885e824db692ee22c7ecbf914de0b7c6eb74"
    family = "unknown"
    file_name = "cartastrap2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:54"
  condition:
    hash.sha256(0, filesize) == "7b2c35cdeee6e5731a3e70f42271885e824db692ee22c7ecbf914de0b7c6eb74"
}

rule MalwareBazaar_unknown_069_75a32b22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75a32b223949d32aef13e7df81e05c71824a73e9040e89e5ed3a544680e6cf68"
    family = "unknown"
    file_name = "dvanet.dll"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:46"
  condition:
    hash.sha256(0, filesize) == "75a32b223949d32aef13e7df81e05c71824a73e9040e89e5ed3a544680e6cf68"
}

rule MalwareBazaar_SnappyClient_070_a04658bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a04658bfb0edbec48f5e285b86f88dd9c950281b0152962b791f6fa3dc6557f4"
    family = "SnappyClient"
    file_name = "hijackloader_snappy_sfx.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:38"
  condition:
    hash.sha256(0, filesize) == "a04658bfb0edbec48f5e285b86f88dd9c950281b0152962b791f6fa3dc6557f4"
}

rule MalwareBazaar_unknown_071_897e7339
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc"
    family = "unknown"
    file_name = "vidar_upx_drop2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:29"
  condition:
    hash.sha256(0, filesize) == "897e73390e048a3ecaff398e3873bef672f21bc108e7680defe9dab84ed239dc"
}

rule MalwareBazaar_unknown_072_201dcc86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b"
    family = "unknown"
    file_name = "vidar_upx_drop1.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:21"
  condition:
    hash.sha256(0, filesize) == "201dcc861676808b46a7f32656f32a97f8fa3338100b3aaa08c8e930fce29d8b"
}

rule MalwareBazaar_unknown_073_5169922a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5169922a759ad7e27f0a0166a04acb53f8264f051011926261ef655f21781df0"
    family = "unknown"
    file_name = "acr_stealer_drop.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:14"
  condition:
    hash.sha256(0, filesize) == "5169922a759ad7e27f0a0166a04acb53f8264f051011926261ef655f21781df0"
}

rule MalwareBazaar_unknown_074_0135fd9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0135fd9e5384dc37dd0567744c19651369de6045dcb4576e384d979c1a429406"
    family = "unknown"
    file_name = "redline_vxlang_helios228.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:51:06"
  condition:
    hash.sha256(0, filesize) == "0135fd9e5384dc37dd0567744c19651369de6045dcb4576e384d979c1a429406"
}

rule MalwareBazaar_VenomRAT_075_a1e4c3eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1e4c3ebe72e6530f0711de3da8f5a4278b055b6cdb894bf43d7930a4add18d6"
    family = "VenomRAT"
    file_name = "asyncrat_github_stage1.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:50:50"
  condition:
    hash.sha256(0, filesize) == "a1e4c3ebe72e6530f0711de3da8f5a4278b055b6cdb894bf43d7930a4add18d6"
}

rule MalwareBazaar_unknown_076_dad9ca5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b"
    family = "unknown"
    file_name = "_runner.pyd"
    file_type = "dll"
    first_seen = "2026-12-03 20:50:41"
  condition:
    hash.sha256(0, filesize) == "dad9ca5a71864aefa77e69144ad0e438de699fccecaeadc918d90f7e50b5068b"
}

rule MalwareBazaar_unknown_077_c4d37b20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d37b20005b55afce3748337a35dfebc31dd8a06c808849a6c5e74e6b25d03b"
    family = "unknown"
    file_name = "stealc_chrome_abe_stage2.exe"
    file_type = "exe"
    first_seen = "2026-12-03 20:50:32"
  condition:
    hash.sha256(0, filesize) == "c4d37b20005b55afce3748337a35dfebc31dd8a06c808849a6c5e74e6b25d03b"
}

rule MalwareBazaar_unknown_078_46cf2f23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46cf2f2397bb53b1fb701228676e878aa7e6fe81c5e19bd96520b58559900fde"
    family = "unknown"
    file_name = "vshell_117_72_112_223_m64_46cf2f2397bb.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:50:23"
  condition:
    hash.sha256(0, filesize) == "46cf2f2397bb53b1fb701228676e878aa7e6fe81c5e19bd96520b58559900fde"
}

rule MalwareBazaar_unknown_079_303e33eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303e33eb1f419f57f2e05853884a3a521291716ca69234f72abe666e00aedc57"
    family = "unknown"
    file_name = "vshell_182_16_98_88_d64_303e33eb1f41.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:50:14"
  condition:
    hash.sha256(0, filesize) == "303e33eb1f419f57f2e05853884a3a521291716ca69234f72abe666e00aedc57"
}

rule MalwareBazaar_unknown_080_d8368e9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8368e9eda04d3866f972d54a39d6241f1e354e228c33e6813cd55d40e77a848"
    family = "unknown"
    file_name = "vshell_182_16_98_88_m64_d8368e9eda04.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:50:05"
  condition:
    hash.sha256(0, filesize) == "d8368e9eda04d3866f972d54a39d6241f1e354e228c33e6813cd55d40e77a848"
}

rule MalwareBazaar_unknown_081_70309f1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70309f1e9e72a44de885f25ad5c6621c562712177640dc3e4c9f4ff08fdd5630"
    family = "unknown"
    file_name = "vshell_45_135_118_214_d64_70309f1e9e72.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:57"
  condition:
    hash.sha256(0, filesize) == "70309f1e9e72a44de885f25ad5c6621c562712177640dc3e4c9f4ff08fdd5630"
}

rule MalwareBazaar_unknown_082_769820a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "769820a63a8a12324bd7291265f2c69c2ba633a7dfc777bb3ab5c2414e3aa8cc"
    family = "unknown"
    file_name = "vshell_45_135_118_214_m64_769820a63a8a.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:49"
  condition:
    hash.sha256(0, filesize) == "769820a63a8a12324bd7291265f2c69c2ba633a7dfc777bb3ab5c2414e3aa8cc"
}

rule MalwareBazaar_unknown_083_7f3cb5a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f3cb5a1c16fef708fac9c8d8804f7bf222cfb7162adfd3b700c63323ea123b8"
    family = "unknown"
    file_name = "vshell_60_205_138_103_d64_7f3cb5a1c16f.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:42"
  condition:
    hash.sha256(0, filesize) == "7f3cb5a1c16fef708fac9c8d8804f7bf222cfb7162adfd3b700c63323ea123b8"
}

rule MalwareBazaar_unknown_084_1769a76d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1769a76d14a0a7c83f7fa39085d3f227e843f9a818ba053d54cff55b53bfc36e"
    family = "unknown"
    file_name = "vshell_60_205_138_103_m64_1769a76d14a0.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:34"
  condition:
    hash.sha256(0, filesize) == "1769a76d14a0a7c83f7fa39085d3f227e843f9a818ba053d54cff55b53bfc36e"
}

rule MalwareBazaar_unknown_085_0f70eeb1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f70eeb10be24dde71c88774603e2e280df14d418c61b27d4f1c19e348090cba"
    family = "unknown"
    file_name = "vshell_129_204_57_13_d64_0f70eeb10be2.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:26"
  condition:
    hash.sha256(0, filesize) == "0f70eeb10be24dde71c88774603e2e280df14d418c61b27d4f1c19e348090cba"
}

rule MalwareBazaar_unknown_086_f5200ae4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5200ae4eff7e9e4ea580ff68ae3c752d3e646bc328517c352b31954b28b49d9"
    family = "unknown"
    file_name = "vshell_129_204_57_13_m64_f5200ae4eff7.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:18"
  condition:
    hash.sha256(0, filesize) == "f5200ae4eff7e9e4ea580ff68ae3c752d3e646bc328517c352b31954b28b49d9"
}

rule MalwareBazaar_unknown_087_4e28d612
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e28d6122c0abb7c3dda774d7f7d2a51ad1aab6912367b29fd3d33e78afcbd50"
    family = "unknown"
    file_name = "vshell_119_42_148_189_d64_4e28d6122c0a.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:09"
  condition:
    hash.sha256(0, filesize) == "4e28d6122c0abb7c3dda774d7f7d2a51ad1aab6912367b29fd3d33e78afcbd50"
}

rule MalwareBazaar_unknown_088_51348908
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5134890846581b73224fd05ccc5a1e37c5acb275878d4f72d6e2943b0e5af666"
    family = "unknown"
    file_name = "vshell_119_42_148_189_m64_513489084658.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:49:01"
  condition:
    hash.sha256(0, filesize) == "5134890846581b73224fd05ccc5a1e37c5acb275878d4f72d6e2943b0e5af666"
}

rule MalwareBazaar_unknown_089_79003cd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79003cd54e1c04bf4556d6d2e72bc4e17795317e2683f1b557b511e2c557cef4"
    family = "unknown"
    file_name = "vshell_119_42_148_186_d64_79003cd54e1c.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:52"
  condition:
    hash.sha256(0, filesize) == "79003cd54e1c04bf4556d6d2e72bc4e17795317e2683f1b557b511e2c557cef4"
}

rule MalwareBazaar_unknown_090_b51a8d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b51a8d03b414ba3cd3f65a8285115d79621a1be0a1ae55e432325a56f7eaba52"
    family = "unknown"
    file_name = "vshell_119_42_148_186_m64_b51a8d03b414.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:44"
  condition:
    hash.sha256(0, filesize) == "b51a8d03b414ba3cd3f65a8285115d79621a1be0a1ae55e432325a56f7eaba52"
}

rule MalwareBazaar_unknown_091_3800b925
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3800b9255dfb4ec0a1083d91497e139fc225a51f53561f17aa999845ee218ca6"
    family = "unknown"
    file_name = "vshell_182_16_98_88_d64_3800b9255dfb.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:36"
  condition:
    hash.sha256(0, filesize) == "3800b9255dfb4ec0a1083d91497e139fc225a51f53561f17aa999845ee218ca6"
}

rule MalwareBazaar_unknown_092_21b1233f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "21b1233f0e2f3a937613e49fb64d57b44d7b27295c6eef2b388a5d0aff05d209"
    family = "unknown"
    file_name = "vshell_182_16_98_88_m64_21b1233f0e2f.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:28"
  condition:
    hash.sha256(0, filesize) == "21b1233f0e2f3a937613e49fb64d57b44d7b27295c6eef2b388a5d0aff05d209"
}

rule MalwareBazaar_unknown_093_b30e1940
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b30e19403751947dc6dde5936fd269ebe76dd241adc87f23e350bb26776fa334"
    family = "unknown"
    file_name = "vshell_119_42_148_187_d64_b30e19403751.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:20"
  condition:
    hash.sha256(0, filesize) == "b30e19403751947dc6dde5936fd269ebe76dd241adc87f23e350bb26776fa334"
}

rule MalwareBazaar_unknown_094_ccf71393
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ccf713937f4af1f0e5b826ad7ac12c95bb6e627b746d1f8ed39695f356d2c05a"
    family = "unknown"
    file_name = "vshell_119_42_148_187_m64_ccf713937f4a.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:12"
  condition:
    hash.sha256(0, filesize) == "ccf713937f4af1f0e5b826ad7ac12c95bb6e627b746d1f8ed39695f356d2c05a"
}

rule MalwareBazaar_unknown_095_6c2146a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c2146a80540a8642cd4d5e5124093ec59febbb055d8d1ca9b2356d5127d35db"
    family = "unknown"
    file_name = "vshell_103_75_190_47_d64_6c2146a80540.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:48:04"
  condition:
    hash.sha256(0, filesize) == "6c2146a80540a8642cd4d5e5124093ec59febbb055d8d1ca9b2356d5127d35db"
}

rule MalwareBazaar_unknown_096_f0144b18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0144b1823efab8cfe9b31816c8287458f1b4fdde2567943729b18a5cd29fe2d"
    family = "unknown"
    file_name = "vshell_103_75_190_47_m64_f0144b1823ef.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:56"
  condition:
    hash.sha256(0, filesize) == "f0144b1823efab8cfe9b31816c8287458f1b4fdde2567943729b18a5cd29fe2d"
}

rule MalwareBazaar_unknown_097_85e1fbec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85e1fbec5e4865cc19039a79e1abb9a8456d7c22a2874b405ed25bf840b48fdb"
    family = "unknown"
    file_name = "vshell_103_75_190_47_d64_85e1fbec5e48.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:48"
  condition:
    hash.sha256(0, filesize) == "85e1fbec5e4865cc19039a79e1abb9a8456d7c22a2874b405ed25bf840b48fdb"
}

rule MalwareBazaar_unknown_098_f8a79c0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8a79c0f96223aaf878245e9c85dbcf0129289e3d7d77fb06e8737dd069cb56e"
    family = "unknown"
    file_name = "vshell_103_75_190_47_m64_f8a79c0f9622.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:40"
  condition:
    hash.sha256(0, filesize) == "f8a79c0f96223aaf878245e9c85dbcf0129289e3d7d77fb06e8737dd069cb56e"
}

rule MalwareBazaar_unknown_099_6c4994b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c4994b657748a820679aacadf24d8c41ed3b6bef81a840f40516660b07b46a2"
    family = "unknown"
    file_name = "vshell_182_16_98_83_d64_6c4994b65774.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:31"
  condition:
    hash.sha256(0, filesize) == "6c4994b657748a820679aacadf24d8c41ed3b6bef81a840f40516660b07b46a2"
}

rule MalwareBazaar_unknown_100_515bdf2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "515bdf2c5f15e0b6316ab6b79c14fba161239dd35395076085f6cfb101300952"
    family = "unknown"
    file_name = "vshell_182_16_98_83_m64_515bdf2c5f15.macho"
    file_type = "macho"
    first_seen = "2026-12-03 20:47:22"
  condition:
    hash.sha256(0, filesize) == "515bdf2c5f15e0b6316ab6b79c14fba161239dd35395076085f6cfb101300952"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
