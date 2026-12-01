# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-01

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 677 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 677 |
| Unique family labels | 16 |
| Unique file types | 11 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 45 |
| Mirai | 33 |
| Prometei | 8 |
| Gafgyt | 2 |
| njrat | 1 |
| WannaCry | 1 |
| RemcosRAT | 1 |
| Hajime | 1 |
| Formbook | 1 |
| LummaStealer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 66 |
| exe | 17 |
| zip | 6 |
| sh | 3 |
| apk | 2 |
| vbs | 1 |
| vbe | 1 |
| js | 1 |
| macho | 1 |
| html | 1 |

## Per-Sample Analysis

### Sample 1: `9a6fb96d4d524f8e`

| Field | Value |
|---|---|
| SHA-256 | `9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a` |
| Family label | `unknown` |
| File name | `mariogta.exe` |
| File type | `exe` |
| First seen | `2026-12-01 16:13:22` |
| Reporter | `iamaachum` |
| Tags | `dropped-by-OffLoader, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea45d1e1310eb3878460ae0b94a146bb` |
| SHA-1 | `1b73dc8dc5c8590f71cc9787f1b992e45e1407e8` |
| SHA-256 | `9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a` |
| SHA3-384 | `00e8fbbe21c827d087dd4884e2125bcefc41d1a9c15cd40000a57f0af1af81234df51843faeb767dea24dec2dad376d9` |
| IMPHASH | `bdc3f86d077b009a921e95453e63daea` |
| TLSH | `T1A2150146F78941EEC52BC57846125536FAB27C060BA09EFF13944A290E3E9E1DF3EB44` |
| SSDEEP | `24576:s1ypsoE/SIpIr6/7Jf4WTvYJvBcMEt8nFG6v:sk+NX/t8G` |
| ICON-DHASH | `4c3271696971b248` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_9a6fb96d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a"
    family = "unknown"
    file_name = "mariogta.exe"
    file_type = "exe"
    first_seen = "2026-12-01 16:13:22"
  condition:
    hash.sha256(0, filesize) == "9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a"
}
```

### Sample 2: `ff68e58fbe285575`

| Field | Value |
|---|---|
| SHA-256 | `ff68e58fbe2855757f183015935b4819ba16326daf1b472e1f1ce414cd204ab7` |
| Family label | `unknown` |
| File name | `getter.php` |
| File type | `exe` |
| First seen | `2026-12-01 16:13:16` |
| Reporter | `iamaachum` |
| Tags | `ClickFix, Efimer, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81577bf01d5bd51fa204834c7d01bb24` |
| SHA-1 | `a105c61156bd9371bd469b68db3c0097f126faa6` |
| SHA-256 | `ff68e58fbe2855757f183015935b4819ba16326daf1b472e1f1ce414cd204ab7` |
| SHA3-384 | `3678d7dc874f64c8fd4ec42e5c4557fba3f85c314f31a0afd4a65019d42bf9838291e7cb3efdef404c710bb3e84970bf` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1FA25E1D837D6A58DD0A7C73695246C18A3201C33AAEAED2F434F1DCA460D7CBEA65473` |
| SSDEEP | `24576:0LJ6RMp6wD0Y5hN4LIRkhGmdzFUywYwTSn6J/:lYDNt4yUGY4dTS6V` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_ff68e58f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff68e58fbe2855757f183015935b4819ba16326daf1b472e1f1ce414cd204ab7"
    family = "unknown"
    file_name = "getter.php"
    file_type = "exe"
    first_seen = "2026-12-01 16:13:16"
  condition:
    hash.sha256(0, filesize) == "ff68e58fbe2855757f183015935b4819ba16326daf1b472e1f1ce414cd204ab7"
}
```

### Sample 3: `170de67a89846662`

| Field | Value |
|---|---|
| SHA-256 | `170de67a898466623e9c25ba7480915a2a64a15b7ffa5775b74a7c49356be364` |
| Family label | `unknown` |
| File name | `cv.sh` |
| File type | `sh` |
| First seen | `2026-12-01 15:55:20` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c57860cee571b1b680b96249486682f` |
| SHA-1 | `24cc4cffbf714473a003c13d43874a001c5d2110` |
| SHA-256 | `170de67a898466623e9c25ba7480915a2a64a15b7ffa5775b74a7c49356be364` |
| SHA3-384 | `0eab914c0b7086f072d2c36fa8145462cd2bb6ca355809a1ccf120275f30182cbf4b14071dc500617af4b97d87b1d029` |
| TLSH | `T10B21CDCD3A32523213618F58F3626208E44A9AF340400EB9F45EE6705FC14CC76AF539` |
| SSDEEP | `24:wmGW8L0JjAHKiBNYC1xK+qhHKiBVYC1xah:XGRWAqQYCXKtqSYCXah` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_170de67a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "170de67a898466623e9c25ba7480915a2a64a15b7ffa5775b74a7c49356be364"
    family = "unknown"
    file_name = "cv.sh"
    file_type = "sh"
    first_seen = "2026-12-01 15:55:20"
  condition:
    hash.sha256(0, filesize) == "170de67a898466623e9c25ba7480915a2a64a15b7ffa5775b74a7c49356be364"
}
```

### Sample 4: `55ad55c5a36a2bde`

| Field | Value |
|---|---|
| SHA-256 | `55ad55c5a36a2bded00ee4050e8a7f8b1a662923713baf532d41c486ad13da23` |
| Family label | `unknown` |
| File name | `v.sh` |
| File type | `sh` |
| First seen | `2026-12-01 15:55:17` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6b6da4dac8fafe5fb61a397e5df418e` |
| SHA-1 | `85f8e3aca6beab1c4d82413b4d6813f616c413e8` |
| SHA-256 | `55ad55c5a36a2bded00ee4050e8a7f8b1a662923713baf532d41c486ad13da23` |
| SHA3-384 | `f8237724f7b45d1cdb814534cde31b209e08cb74b65146a88c5512968d4d5e753abc7b49023d66c93f35c36fa1f96f9c` |
| TLSH | `T1A5C08C8F00325A33870A4E88B3917BFEC1028EF2D0504E32982B5B70A6813CC3EA53D6` |
| SSDEEP | `3:TKH/LJ6FkK3jISdTsULU5USK8WhKBoRTeWkdG7LWaNP3LISdTsULU5USKHSIKBok:CJ6F93dRLF8WcBi6WkEPWaNPb3dRLFyn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_55ad55c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "55ad55c5a36a2bded00ee4050e8a7f8b1a662923713baf532d41c486ad13da23"
    family = "unknown"
    file_name = "v.sh"
    file_type = "sh"
    first_seen = "2026-12-01 15:55:17"
  condition:
    hash.sha256(0, filesize) == "55ad55c5a36a2bded00ee4050e8a7f8b1a662923713baf532d41c486ad13da23"
}
```

### Sample 5: `dabc6f9896dac8a7`

| Field | Value |
|---|---|
| SHA-256 | `dabc6f9896dac8a7f33c4908bfe362cb22b088e059b3e84e0fd1939f69f4af6e` |
| Family label | `Mirai` |
| File name | `uw_bot_mipsel` |
| File type | `elf` |
| First seen | `2026-12-01 15:55:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf31804662edf893e16aca5ec456860e` |
| SHA-1 | `d51a4afc5c1e0d780bf688e9cab2f594d6024d3c` |
| SHA-256 | `dabc6f9896dac8a7f33c4908bfe362cb22b088e059b3e84e0fd1939f69f4af6e` |
| SHA3-384 | `d8fb9fa30510acad220e5d55e0040325d48c283233ec4b852a85d562b9f89e6e5d37890fe27987d423a0ff16b5dabdc0` |
| TLSH | `T17DB55B02AF824FF3C8DBCF70592FC31705DDEC9399D9243976A88B4CB65660E4997988` |
| TELFHASH | `t114b01183c2200b8222ebfb202c0308e2000ab20aaf8b0a08ae08ca820a20800022008c` |
| SSDEEP | `24576:ZC9LiLJmXxggfeGRelvibwAyv1f+AqfZ2ASkTdSa3hgw0yOW7wPjCa2PNkvJy/7r:4vs4KAvccyjCa22Jy/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_dabc6f98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dabc6f9896dac8a7f33c4908bfe362cb22b088e059b3e84e0fd1939f69f4af6e"
    family = "Mirai"
    file_name = "uw_bot_mipsel"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:15"
  condition:
    hash.sha256(0, filesize) == "dabc6f9896dac8a7f33c4908bfe362cb22b088e059b3e84e0fd1939f69f4af6e"
}
```

### Sample 6: `95561256b568256f`

| Field | Value |
|---|---|
| SHA-256 | `95561256b568256ffc18ad94fbb624c78d5ec66d7967f8b82b71ee6820a7ed70` |
| Family label | `unknown` |
| File name | `.ke876d3_bot_ppc64` |
| File type | `elf` |
| First seen | `2026-12-01 15:55:12` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `179426560c2c8fd65b3bcfed306e1947` |
| SHA-1 | `5c3468fdea718154b09c7f41a6cc8205a37421da` |
| SHA-256 | `95561256b568256ffc18ad94fbb624c78d5ec66d7967f8b82b71ee6820a7ed70` |
| SHA3-384 | `be02e8281d6170b7af1d5d7b775868ff2d003b91f50c810b37ca975276f5339d0baed4743752de0dfc37fe99c3b995e3` |
| TLSH | `T1D8B56B80F7489226D84B0B324CA30BA467506E46D2E4896F660DF77F16B16FE6D4FF90` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:y5ibEIaFlbfq31D267nCoSnpXBzXG4YLFW0KeVa+Xu:y5lIaFdM3LFF/VNXu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_95561256
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95561256b568256ffc18ad94fbb624c78d5ec66d7967f8b82b71ee6820a7ed70"
    family = "unknown"
    file_name = ".ke876d3_bot_ppc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:12"
  condition:
    hash.sha256(0, filesize) == "95561256b568256ffc18ad94fbb624c78d5ec66d7967f8b82b71ee6820a7ed70"
}
```

### Sample 7: `ca0945cbeed75125`

| Field | Value |
|---|---|
| SHA-256 | `ca0945cbeed75125847a391d518b676ece4033c3095911233ced3cacd434de84` |
| Family label | `unknown` |
| File name | `bot_arm64` |
| File type | `elf` |
| First seen | `2026-12-01 15:55:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `924e3f1cd69c09a33137115ca201e656` |
| SHA-1 | `a6b95ec06fa20c2ce7cb1fa4c45ae80d5d84b467` |
| SHA-256 | `ca0945cbeed75125847a391d518b676ece4033c3095911233ced3cacd434de84` |
| SHA3-384 | `5ef3fe657c6622d3f7f428e228bccf0ce767561c4076b488efe08dadb770f924d9823b91d82cfeda68d9d57857c3c7ee` |
| TLSH | `T1E7B54B947C2CB822D9C97A757F2542D87239FD4A9F8183277A14BBAD79F23548F12320` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:RXjiW1WICPy49s3109RZ1XZqgj07x/wXTf7prqd49W8SPrK3WscqlrxXjwgwzT0w:RXGW1Wp+6TGwzmbT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_ca0945cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca0945cbeed75125847a391d518b676ece4033c3095911233ced3cacd434de84"
    family = "unknown"
    file_name = "bot_arm64"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:09"
  condition:
    hash.sha256(0, filesize) == "ca0945cbeed75125847a391d518b676ece4033c3095911233ced3cacd434de84"
}
```

### Sample 8: `6561baab9b0260cb`

| Field | Value |
|---|---|
| SHA-256 | `6561baab9b0260cbfc315236702c5c6a5897f34baaf0d10d512f2c8f77fcf1b1` |
| Family label | `unknown` |
| File name | `bot_mips` |
| File type | `elf` |
| First seen | `2026-12-01 15:55:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `472f161972d4da7e568413d2d06bf92a` |
| SHA-1 | `e9ab6c405b6c9d5b18670558cc6bfbad22da6177` |
| SHA-256 | `6561baab9b0260cbfc315236702c5c6a5897f34baaf0d10d512f2c8f77fcf1b1` |
| SHA3-384 | `a87b133449cb69802ba6078c29c49502739f3067e0bcb4b0f99f025708915d9d3b5423770fc2dd71505613040fb0602f` |
| TLSH | `T11EC519133B28DB4EC62811305CB2CAD42B395C9942D69517B782F32AB9F20BD5D6EDF1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:gmewxaehPeFbKkzNsLzJjCIQCjZftzXtskiRQNJJSE+XD:dzj1ziRQjJ0XD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_6561baab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6561baab9b0260cbfc315236702c5c6a5897f34baaf0d10d512f2c8f77fcf1b1"
    family = "unknown"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:06"
  condition:
    hash.sha256(0, filesize) == "6561baab9b0260cbfc315236702c5c6a5897f34baaf0d10d512f2c8f77fcf1b1"
}
```

### Sample 9: `d3020c7914dc62ea`

| Field | Value |
|---|---|
| SHA-256 | `d3020c7914dc62ea3b9958700937cdbd0d818e0922020ad232e9348ad0d378dc` |
| Family label | `unknown` |
| File name | `bot_ppc64le` |
| File type | `elf` |
| First seen | `2026-12-01 15:55:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `243499ef4cb2055348da8ad9e781a09c` |
| SHA-1 | `84e4a43ce3bd3db45b9f4a759252dea7044ba296` |
| SHA-256 | `d3020c7914dc62ea3b9958700937cdbd0d818e0922020ad232e9348ad0d378dc` |
| SHA3-384 | `fb108b71c4b1f45750d31e769fc57242966f82fa15f7eebd97f4621b5cee7ff31cf7a6c0b8bf9c1656198d24746482ca` |
| TLSH | `T1D3B54A02BA081F95C9554A3385B70E913766AE496F319753EB18F67F78B23060F1EF88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:7Pyo8SGF3fubkl55ry6BY6Zttsy24BZXqbIF8NCtNQ0y57T9eIHUdzd0cFuYeQtb:7PyA6BL24BVavyNJbsAjj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_d3020c79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3020c7914dc62ea3b9958700937cdbd0d818e0922020ad232e9348ad0d378dc"
    family = "unknown"
    file_name = "bot_ppc64le"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:03"
  condition:
    hash.sha256(0, filesize) == "d3020c7914dc62ea3b9958700937cdbd0d818e0922020ad232e9348ad0d378dc"
}
```

### Sample 10: `e83c7f6ffbdb1316`

| Field | Value |
|---|---|
| SHA-256 | `e83c7f6ffbdb131600dae28a199f142bc52d3f28540d04c7c696de8c935da2ca` |
| Family label | `Mirai` |
| File name | `uw_bot_x86` |
| File type | `elf` |
| First seen | `2026-12-01 15:55:00` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e7348f3692a34079ec87d90735dda079` |
| SHA-1 | `37dafaeefedf9da4619e32977bf61dff1dc43e1c` |
| SHA-256 | `e83c7f6ffbdb131600dae28a199f142bc52d3f28540d04c7c696de8c935da2ca` |
| SHA3-384 | `b38114a2e7f37a845bc3d38a52c41bd1d1652cb26d1f3be59499e8c1ecc64489571ca541c892d5f8cb5e4b96e412e746` |
| TLSH | `T10EB55B86DB83CCB0F9C35BF9124FD7FA156069254407A9F9FB4C8E7A71736412E0A268` |
| TELFHASH | `t1eac09b4354525f5712d7ea543d0215d21dd575179f8f9d846f44c9c17e3454f016104d` |
| SSDEEP | `49152:TLPy61QZAni97T2WgUlAl1hj+hNZIpjUL9cH6l7fx5fLI8n7J:TLPy61Vni9gUlAl1hj+hNZIpAu+fR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_e83c7f6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e83c7f6ffbdb131600dae28a199f142bc52d3f28540d04c7c696de8c935da2ca"
    family = "Mirai"
    file_name = "uw_bot_x86"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:00"
  condition:
    hash.sha256(0, filesize) == "e83c7f6ffbdb131600dae28a199f142bc52d3f28540d04c7c696de8c935da2ca"
}
```

### Sample 11: `4ae87eb7e82191d4`

| Field | Value |
|---|---|
| SHA-256 | `4ae87eb7e82191d44e16087799ff3964277fd39fee592d40b120fc45ecdb7241` |
| Family label | `unknown` |
| File name | `.ke876d3_bot_arm` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:57` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb87cfd5cc2ff7f2c5a7ec8559469a22` |
| SHA-1 | `4d25adf44601ccdc848352d616fabb7454707b32` |
| SHA-256 | `4ae87eb7e82191d44e16087799ff3964277fd39fee592d40b120fc45ecdb7241` |
| SHA3-384 | `d2be5df5bba3ddebbd9bb26b75d8bb28739bbac7c0eb23cebf365a72b1ab9090c0187109a78e65117e817add681faa06` |
| TLSH | `T14CB5F8577CD28947C4E52677B8BE81C433A25EB99F8A53276D04FE3C3ABE1990A35304` |
| TELFHASH | `t1d2e02b0a464d1f4c2bc050c011861a388be9fefc1314ef00cd4e16a94742cca70dc067` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:Y8kqjZc2zf0iVKJCT6CE3YzZ6xwLK6daDuq7+NO/K+u7jOjx1EOKZKM0RuD8Wx15:zx4pMjrkqh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_4ae87eb7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ae87eb7e82191d44e16087799ff3964277fd39fee592d40b120fc45ecdb7241"
    family = "unknown"
    file_name = ".ke876d3_bot_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:57"
  condition:
    hash.sha256(0, filesize) == "4ae87eb7e82191d44e16087799ff3964277fd39fee592d40b120fc45ecdb7241"
}
```

### Sample 12: `fa4f4f3f6e92a599`

| Field | Value |
|---|---|
| SHA-256 | `fa4f4f3f6e92a599e415db0ee981994903affa9320bbc849d072603cc83ad5e1` |
| Family label | `unknown` |
| File name | `bot_amd64` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:54` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6cda62f550e0fd96da7b155c1ff3ded6` |
| SHA-1 | `0da42177659bcf3b1076a4f77d60f597e8d17598` |
| SHA-256 | `fa4f4f3f6e92a599e415db0ee981994903affa9320bbc849d072603cc83ad5e1` |
| SHA3-384 | `2990d0925e2eacf493ac9cf254ea746424558e255d0e0bbe50820121eacd2a371c79211830fc0b3021249703a63a2401` |
| TLSH | `T13EB54A17BCA048EAC0AE923189679253BB71BC490F2023D77E50B77C2F76BD099B9754` |
| TELFHASH | `t1e2024e7149bc38b5a6dad910b392b4b46a7b29b466fc34b05163a890ffc5fc05cd5833` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:6fSW0vTtSc/Rib9rI31sca9MQzs2luQrM:6moFSKMFxQrM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_fa4f4f3f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa4f4f3f6e92a599e415db0ee981994903affa9320bbc849d072603cc83ad5e1"
    family = "unknown"
    file_name = "bot_amd64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:54"
  condition:
    hash.sha256(0, filesize) == "fa4f4f3f6e92a599e415db0ee981994903affa9320bbc849d072603cc83ad5e1"
}
```

### Sample 13: `4ca23c629ad3bc7a`

| Field | Value |
|---|---|
| SHA-256 | `4ca23c629ad3bc7adc85118b7350167cd0860911f1f0f09ccd4da685aa7de95e` |
| Family label | `unknown` |
| File name | `bot_mipsle` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:51` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2cf2f7676975eac3b364b0b775cbe5f7` |
| SHA-1 | `e03467f57643727cefce81c7141dd77308a47b56` |
| SHA-256 | `4ca23c629ad3bc7adc85118b7350167cd0860911f1f0f09ccd4da685aa7de95e` |
| SHA3-384 | `32a0152227ba95e483f528eae50523af54bb34ec658471db101ee61ad9ab6240296c4783bb4112d7f772b75d2ee6d21e` |
| TLSH | `T15DC5C614BDC52FA6C02C4F7594EA899623A49D045BF14A3631A4FFEDB9762387F0398C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:3p6/tE7OaZkykZxBxmH5OYrTwee6p6rtLPF9uCXWz68TP8ipbs9fK:3pd7OJzAweeK6rtLPF9uCX7ipg9S` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_4ca23c62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ca23c629ad3bc7adc85118b7350167cd0860911f1f0f09ccd4da685aa7de95e"
    family = "unknown"
    file_name = "bot_mipsle"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:51"
  condition:
    hash.sha256(0, filesize) == "4ca23c629ad3bc7adc85118b7350167cd0860911f1f0f09ccd4da685aa7de95e"
}
```

### Sample 14: `93ad1015a8d0ff6d`

| Field | Value |
|---|---|
| SHA-256 | `93ad1015a8d0ff6d66e071b47a21b094fe63d63d1d00f01fb2d8537e6a96dbd8` |
| Family label | `unknown` |
| File name | `bot_arm7` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:49` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be1d4eb90c4304f164418956235fc2f8` |
| SHA-1 | `7de2d71910d965b75d59f7f3ce8dd4be43e92b65` |
| SHA-256 | `93ad1015a8d0ff6d66e071b47a21b094fe63d63d1d00f01fb2d8537e6a96dbd8` |
| SHA3-384 | `935866569a32629a621730edc84b2a0688ab9f32c0e24178001c876231919e3060b261766fc349f0ee1adb551896ad4a` |
| TLSH | `T1D8A5F857BC914947C4E53A37ACBE81D433664EB99B8A53176D08FE3C3ABE2D90A34314` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:poRczkeMGXL1aGwTbVycHhP8G+fTfwfl4UcDIRiODDCkUUmjOLKI6dXXXs1jC7ms:MeB0x8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_93ad1015
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93ad1015a8d0ff6d66e071b47a21b094fe63d63d1d00f01fb2d8537e6a96dbd8"
    family = "unknown"
    file_name = "bot_arm7"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:49"
  condition:
    hash.sha256(0, filesize) == "93ad1015a8d0ff6d66e071b47a21b094fe63d63d1d00f01fb2d8537e6a96dbd8"
}
```

### Sample 15: `4e8b579b22f5f4dc`

| Field | Value |
|---|---|
| SHA-256 | `4e8b579b22f5f4dc16b5a6e5d4df8515159596761e5f3df20af53b5d5e1db5ea` |
| Family label | `Mirai` |
| File name | `uw_bot_arm` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:46` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b4981e69b24d748a3a9d32630bb800a9` |
| SHA-1 | `6c2d63906a865b6c9c1502182dc7124398a67159` |
| SHA-256 | `4e8b579b22f5f4dc16b5a6e5d4df8515159596761e5f3df20af53b5d5e1db5ea` |
| SHA3-384 | `d49d8ac9b56f2e94a40009ca8fa93a09ac2997a562da018c45fce44793c483ff5fdf242db4ead5d9c8748bc22e5b4dfe` |
| TLSH | `T17995E806B9819F21C5E12B75B25F6278B7134FB6CADE3204D91A4A3437E385E472BBC1` |
| TELFHASH | `t182a00243d6104b4663efdf213d0749e640133359efcb5858bf48dbc21971904136045c` |
| SSDEEP | `24576:abgpd7SNnPJpBWvB+e3GujCfCFSKx39tDLTxWM3TrZh3X5Fbn/Yh/0WH:aN8CfCUQb5Fbw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_4e8b579b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e8b579b22f5f4dc16b5a6e5d4df8515159596761e5f3df20af53b5d5e1db5ea"
    family = "Mirai"
    file_name = "uw_bot_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:46"
  condition:
    hash.sha256(0, filesize) == "4e8b579b22f5f4dc16b5a6e5d4df8515159596761e5f3df20af53b5d5e1db5ea"
}
```

### Sample 16: `2f5e028b84da34f0`

| Field | Value |
|---|---|
| SHA-256 | `2f5e028b84da34f0bf69e468b83e0e2c39fb92b67c3877710b857049412085ad` |
| Family label | `Gafgyt` |
| File name | `tinybeacon_mipsle` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b7870b389d3a75bfb700d52a018f3a6` |
| SHA-1 | `7bda686493981adba428bd43e9492d5346a578f5` |
| SHA-256 | `2f5e028b84da34f0bf69e468b83e0e2c39fb92b67c3877710b857049412085ad` |
| SHA3-384 | `0a0a28ebd2dcbfa7fc4dccb9a879567957d3c573a016575fc20c217c727c3d04f2bfd3f26136db2d93ee796aa01bafa0` |
| TLSH | `T1C7D46C02AF445FEBC07ECE30096DC257049DA9D31685522673FCDA4CBA6AA4E0FE75D8` |
| SSDEEP | `12288:SDdecjpxY5VRr2zirnjx2HxUWGvxPoOc6QqSvIldmgCLW2Klyots9xA9I/gFVAEz:C+trnjwxAvhqsGz` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_016_2f5e028b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f5e028b84da34f0bf69e468b83e0e2c39fb92b67c3877710b857049412085ad"
    family = "Gafgyt"
    file_name = "tinybeacon_mipsle"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:43"
  condition:
    hash.sha256(0, filesize) == "2f5e028b84da34f0bf69e468b83e0e2c39fb92b67c3877710b857049412085ad"
}
```

### Sample 17: `6c301cc805acb824`

| Field | Value |
|---|---|
| SHA-256 | `6c301cc805acb824984f27be2315bb886207bbd0ac6fad304991094fb900eb20` |
| Family label | `unknown` |
| File name | `bot_arm` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:40` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f791bc1e6732436fd45e47e89e624c0` |
| SHA-1 | `3c8f0e24e15697650c7fcfbb0d26d9c2a2f9e59e` |
| SHA-256 | `6c301cc805acb824984f27be2315bb886207bbd0ac6fad304991094fb900eb20` |
| SHA3-384 | `8e819227ccec1f9dbaa1e60af654ee4c55d96f1c31d01bdcf534458d0e830dcf3e38cfd5272f4c466acdce3e84104d6a` |
| TLSH | `T185B5E75778924943C4E53A77ACBE81C433625EB99F8A532B6D04FE3C3ABE1D90A35314` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:ra8dmyAkrerDPPI6wAjSAWrCdMtOA3l0wAlwGT40sfEW/LFO8oTF+3sEz1ziwzI1:vt6dgp6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_6c301cc8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c301cc805acb824984f27be2315bb886207bbd0ac6fad304991094fb900eb20"
    family = "unknown"
    file_name = "bot_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:40"
  condition:
    hash.sha256(0, filesize) == "6c301cc805acb824984f27be2315bb886207bbd0ac6fad304991094fb900eb20"
}
```

### Sample 18: `a43dfdb0717ffb40`

| Field | Value |
|---|---|
| SHA-256 | `a43dfdb0717ffb40418caacf65ea63fffdad257358dea3bf021916a02262921a` |
| Family label | `unknown` |
| File name | `.ke876d3_bot_arm7` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:38` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d5bd3400911dfea9096e706bfaf17b06` |
| SHA-1 | `d3680a6062879bc65c1c6e33a8ce2b602c75fa1a` |
| SHA-256 | `a43dfdb0717ffb40418caacf65ea63fffdad257358dea3bf021916a02262921a` |
| SHA3-384 | `0bb37c45c21349d3114f58c697322b90cd3347d970df3daa38da9ce9254f430cd32a0c81234496d8b6ac1ba571a8cdc9` |
| TLSH | `T14BA5F847BCD14947C4E43637ACBE81D833664EB99B8A52276D09FE3C3ABE1D90A35314` |
| TELFHASH | `t1dae0c28a890d1bc85ba0108561964905cae1bdfd0a18be1cce4a324d9a42ccb7088423` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:ivoYtTu18rBF+3xY8uuSv5ja5F6CTtxfVYZ160hWsIhmBEerOp0GGw95h5kZVKuH:QuKZWfSHrbH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_a43dfdb0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a43dfdb0717ffb40418caacf65ea63fffdad257358dea3bf021916a02262921a"
    family = "unknown"
    file_name = ".ke876d3_bot_arm7"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:38"
  condition:
    hash.sha256(0, filesize) == "a43dfdb0717ffb40418caacf65ea63fffdad257358dea3bf021916a02262921a"
}
```

### Sample 19: `db301dc28ab2940c`

| Field | Value |
|---|---|
| SHA-256 | `db301dc28ab2940cf2d372636b76924676fd55fa45df09cdd9748dd7110a455f` |
| Family label | `unknown` |
| File name | `bot_386` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:35` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c6a0bd3d8e0cddbc1a9b5d29606f304b` |
| SHA-1 | `1ffecb0b42c834545726a8cfe9947208e86028ab` |
| SHA-256 | `db301dc28ab2940cf2d372636b76924676fd55fa45df09cdd9748dd7110a455f` |
| SHA3-384 | `590320c4e1114d7755e5fbed89d8bb31230d9e38cf4f973de12e1fd29243ab25ca45bc73fe7f130431ee4613123f5e2e` |
| TLSH | `T18CA50810FDCB08F2E9031E3145ABA26F27359D054F24DBC7EA447F6EEA376A51932219` |
| TELFHASH | `t19a629cb725ad94ec67f044168a6b7110cee6e02716e0797118f368d0ab73f436f369b8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:slbPKagUBL7jblIzm5/38HOngNp+nDAtX9YDwIurvqhODJoD1RTajYqhkb3rBIXs:sriQWTHYmg3Tye` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_db301dc2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db301dc28ab2940cf2d372636b76924676fd55fa45df09cdd9748dd7110a455f"
    family = "unknown"
    file_name = "bot_386"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:35"
  condition:
    hash.sha256(0, filesize) == "db301dc28ab2940cf2d372636b76924676fd55fa45df09cdd9748dd7110a455f"
}
```

### Sample 20: `6f93672e1658c8f2`

| Field | Value |
|---|---|
| SHA-256 | `6f93672e1658c8f2d201c284adba8c0d72ca68b020fd7b4b71290340d2bbee95` |
| Family label | `unknown` |
| File name | `bot_ppc64` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:32` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0bf3e4692d8726705e8c60f02f3daf3e` |
| SHA-1 | `0972087af28fa9ee13b87d2d19c36e3d99ddfcf2` |
| SHA-256 | `6f93672e1658c8f2d201c284adba8c0d72ca68b020fd7b4b71290340d2bbee95` |
| SHA3-384 | `3b4603d5db0ae06007d999df3da767dd2829dbea140bb6febc474e9c66727b50729eb283c0705fe266f0ea0edc9e074a` |
| TLSH | `T1FDB55C80F7089226D84B0B324CA30BB477506E46D6E4896F630DF76F16B16FE994BF94` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:80ftPOryHe43VMrgni2TJaK3e89nOoNXCQ2G6z2G4dLZW0MhwU+XA:tfYryFVbi6kyLZFqwPXA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_6f93672e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f93672e1658c8f2d201c284adba8c0d72ca68b020fd7b4b71290340d2bbee95"
    family = "unknown"
    file_name = "bot_ppc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:32"
  condition:
    hash.sha256(0, filesize) == "6f93672e1658c8f2d201c284adba8c0d72ca68b020fd7b4b71290340d2bbee95"
}
```

### Sample 21: `de407d92d428e0d2`

| Field | Value |
|---|---|
| SHA-256 | `de407d92d428e0d298ede028d2db6fbfc8e2e6af9b3b2f9692beab1649486a21` |
| Family label | `Mirai` |
| File name | `uw_bot_x86_64` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6bb30db0c8eb93020170e9f0f3628a3` |
| SHA-1 | `3d5fbd60b76251b41ddfb5b30fe4fbd2c174e8d7` |
| SHA-256 | `de407d92d428e0d298ede028d2db6fbfc8e2e6af9b3b2f9692beab1649486a21` |
| SHA3-384 | `6ad76334557e3017bc201c0d7874f287fb597b17074b85505e6af9c83bbe5f3ed381bd4021c2b61764aa4d879bfd24ca` |
| TLSH | `T12EB55C17A6F39E78D0CBDA74668BC2624530F8B08E352C3B7785CD351AE2D99172DB21` |
| TELFHASH | `t114b01183c2200b8222ebfb202c0308e2000ab20aaf8b0a08ae08ca820a20800022008c` |
| SSDEEP | `24576:r02wVT9fXQQ+2h+wyzDPwDQNgx1k09bYkFcgdkwNqXoWmD1v6GSktOJLmWON5:r02wVT9fXQQH2UDQNg80NrFswkOntC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_de407d92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de407d92d428e0d298ede028d2db6fbfc8e2e6af9b3b2f9692beab1649486a21"
    family = "Mirai"
    file_name = "uw_bot_x86_64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:29"
  condition:
    hash.sha256(0, filesize) == "de407d92d428e0d298ede028d2db6fbfc8e2e6af9b3b2f9692beab1649486a21"
}
```

### Sample 22: `ec62094790342fd2`

| Field | Value |
|---|---|
| SHA-256 | `ec62094790342fd23ba79b7b0514c6e73874e19c1e747b2732e2a5dcf3fcf0cd` |
| Family label | `unknown` |
| File name | `orig_bot_mipsle` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:26` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `77bda8434c935168f0426a6f3144d15d` |
| SHA-1 | `f1886b092449afacb9b8ff876b08bee86ffbc793` |
| SHA-256 | `ec62094790342fd23ba79b7b0514c6e73874e19c1e747b2732e2a5dcf3fcf0cd` |
| SHA3-384 | `eccc1835251ef48f3e43cfa8c646b2f24188177f4ba60745c29c996a04f77c495b8d6520f03e2e3375b3696a6d227db1` |
| TLSH | `T130C5D604BDC43FA7C02C4B7594EA899623A49D145AF1463625A4FEEDBC76238BF079CC` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:r5W/3Nsq8OjohfK+ko5t862+4LPM9uCCHzB8C9xiplFt8be:MzZ6t4LPM9uCCzip/tse` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_ec620947
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec62094790342fd23ba79b7b0514c6e73874e19c1e747b2732e2a5dcf3fcf0cd"
    family = "unknown"
    file_name = "orig_bot_mipsle"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:26"
  condition:
    hash.sha256(0, filesize) == "ec62094790342fd23ba79b7b0514c6e73874e19c1e747b2732e2a5dcf3fcf0cd"
}
```

### Sample 23: `fe00528be10bfda4`

| Field | Value |
|---|---|
| SHA-256 | `fe00528be10bfda4ad8c0d77adc9eea8508fccf6849ccb64d43aef82932211ad` |
| Family label | `unknown` |
| File name | `.k862de3_bot_amd64` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:24` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3262143429efbd86e3061e62e8010d9` |
| SHA-1 | `5baf9225a11cdedbd63f8e020bef4609b22a5c53` |
| SHA-256 | `fe00528be10bfda4ad8c0d77adc9eea8508fccf6849ccb64d43aef82932211ad` |
| SHA3-384 | `de4a71ef51537833839e88b649bfadfff97ffc18ff205c10735ec65349a60efc20b057100b9bc7d084f4a26cda4906fa` |
| TLSH | `T1BCB54A17BCA144EAC0AE923189669696BB71BC494F3023D73E60B73C2F72FD09979744` |
| TELFHASH | `t1df023a3409bc39b4b6d6d910b352b4b89a7b29b566fd34b06023a980ffc5f805dd2873` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:WfpW5OU6zZdDEmls+7DqsaKvbC7iypsQQz0mXqkyKMWaVorLLnct4yqMJKFk09Nh:WfpWz6zTDEUs+nqQvbCeRBfP9F0g+EQW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_fe00528b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe00528be10bfda4ad8c0d77adc9eea8508fccf6849ccb64d43aef82932211ad"
    family = "unknown"
    file_name = ".k862de3_bot_amd64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:24"
  condition:
    hash.sha256(0, filesize) == "fe00528be10bfda4ad8c0d77adc9eea8508fccf6849ccb64d43aef82932211ad"
}
```

### Sample 24: `37519d83ca1ea26a`

| Field | Value |
|---|---|
| SHA-256 | `37519d83ca1ea26a463ad00cb4e218603a4bf69b40d890f80cd37b04c3a989ef` |
| Family label | `unknown` |
| File name | `orig_bot_ppc64le` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:21` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22a4ceb66f9201a96bdfc9b69320d815` |
| SHA-1 | `e2e8801fb80e1f67b9d318d08d6adb4b5642261d` |
| SHA-256 | `37519d83ca1ea26a463ad00cb4e218603a4bf69b40d890f80cd37b04c3a989ef` |
| SHA3-384 | `48dcf7a02c2540d13758ef9a6947a3949c112a20695f63f6a4ceb0d6f554ccc73bcfa483ca5a89388c76e69973a6a3ae` |
| TLSH | `T15AB53902BA481F99C9944A3385A70E903766AD586F315753EB08B67F7CB33064F1EF98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:wCyYANO6haZ6x/W6rVwgrgbngU4WBLYBBJWqTm7YsMfkXtRE+Eu+zwfzMTutoM2b:wCyEgreBLY/Q5vsbGAh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_37519d83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37519d83ca1ea26a463ad00cb4e218603a4bf69b40d890f80cd37b04c3a989ef"
    family = "unknown"
    file_name = "orig_bot_ppc64le"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:21"
  condition:
    hash.sha256(0, filesize) == "37519d83ca1ea26a463ad00cb4e218603a4bf69b40d890f80cd37b04c3a989ef"
}
```

### Sample 25: `24b87847176cbada`

| Field | Value |
|---|---|
| SHA-256 | `24b87847176cbada5e3b2f07435be8fcfd18c62536e625789ae6cb9eef21f0af` |
| Family label | `Mirai` |
| File name | `uw_bot_armhf` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `181cfdfd514134bf33f8eee4d1263093` |
| SHA-1 | `965b3990f41bef2707fcfcb63fa740942e57ff4b` |
| SHA-256 | `24b87847176cbada5e3b2f07435be8fcfd18c62536e625789ae6cb9eef21f0af` |
| SHA3-384 | `5036642a90783cf6a738d18fc9c0ae225615d12dec1b4cddf4562f5654746763e5a1b6354851a3f2f146b78ea2613baa` |
| TLSH | `T183758D47EE870D20CCF73FBE21AB9174A7739E264A590D54EB8AF43827D2504671ABD0` |
| TELFHASH | `t114b01183c2200b8222ebfb202c0308e2000ab20aaf8b0a08ae08ca820a20800022008c` |
| SSDEEP | `24576:8/dhi0qgfMvAXwKE3IZd9L7lw8O0lVBLOWyi3FQw5A:8OqfMvuhu8OKzOWV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_24b87847
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24b87847176cbada5e3b2f07435be8fcfd18c62536e625789ae6cb9eef21f0af"
    family = "Mirai"
    file_name = "uw_bot_armhf"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:18"
  condition:
    hash.sha256(0, filesize) == "24b87847176cbada5e3b2f07435be8fcfd18c62536e625789ae6cb9eef21f0af"
}
```

### Sample 26: `811f181bd264c587`

| Field | Value |
|---|---|
| SHA-256 | `811f181bd264c58758ddd777dee6c4534f9ddd926d58c280bc22971e5f94cb3a` |
| Family label | `unknown` |
| File name | `.ke876d3_bot_386` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:15` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76ce34271f4de04d4ff443255b4547e8` |
| SHA-1 | `24d4cae4c8b18ffe514782699452c8d69b76446d` |
| SHA-256 | `811f181bd264c58758ddd777dee6c4534f9ddd926d58c280bc22971e5f94cb3a` |
| SHA3-384 | `8ceddd7319885a3aa527a6a10d119ea9d6d4ca5dd00fcbbaa3e690ee4aeb95e7e77998545723b1a3cbae56438551cdcd` |
| TLSH | `T1EEA52910FACB08F2E9071E3149ABA26F27359D054F24EBC7E6447F2EFA375951932219` |
| TELFHASH | `t127628ab7156d94ec67f048158aab3110dee6e03726e0397208f368d1b772f136b3a978` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:gw35c8+5UBLP+lLjH+ave8/9dm1Ds+6E6dAHo9D7D6mKY7hE0S1DLuM7Bye/ZqpK:gdRHDqwMwSVjxesTJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_811f181b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "811f181bd264c58758ddd777dee6c4534f9ddd926d58c280bc22971e5f94cb3a"
    family = "unknown"
    file_name = ".ke876d3_bot_386"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:15"
  condition:
    hash.sha256(0, filesize) == "811f181bd264c58758ddd777dee6c4534f9ddd926d58c280bc22971e5f94cb3a"
}
```

### Sample 27: `6178aa74723ba179`

| Field | Value |
|---|---|
| SHA-256 | `6178aa74723ba179d8296806d31d5f6b253f4c7e6b5d254b424289f4ecf77222` |
| Family label | `unknown` |
| File name | `orig_bot_arm64` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:12` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1128793d69610ef9a36333ed9335eb6a` |
| SHA-1 | `7d872b201423b91261ec241632f1cbd6825e7bbe` |
| SHA-256 | `6178aa74723ba179d8296806d31d5f6b253f4c7e6b5d254b424289f4ecf77222` |
| SHA3-384 | `716a18d2ae34b5ed4e7b9b7cf8b19a155b02dc22c6444e77da9a9977b20be24bc71a282b8b6b4d9f0e630039b11e6e55` |
| TLSH | `T161B56C987C2CB822D9C96E753F2501D87239FD499F41832B7A14BBAD6AF33548F16360` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:JCza+IwxSA9C8LijqfBLKUt9zlYeKouawrtLDcnjVqbwfGV7gNzqb4z:IzrIwVVBJi+Mq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_6178aa74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6178aa74723ba179d8296806d31d5f6b253f4c7e6b5d254b424289f4ecf77222"
    family = "unknown"
    file_name = "orig_bot_arm64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:12"
  condition:
    hash.sha256(0, filesize) == "6178aa74723ba179d8296806d31d5f6b253f4c7e6b5d254b424289f4ecf77222"
}
```

### Sample 28: `75cdfdfa3c4a6025`

| Field | Value |
|---|---|
| SHA-256 | `75cdfdfa3c4a602503a83b6acb5c530b56145f864fae79baad4ede06284dbf5f` |
| Family label | `Mirai` |
| File name | `tinybeacon_arm` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2326db16031116764d67942f3e763e1a` |
| SHA-1 | `b0f6b32c2b2cb3e0d999ed8fae5dd8ed0020bf06` |
| SHA-256 | `75cdfdfa3c4a602503a83b6acb5c530b56145f864fae79baad4ede06284dbf5f` |
| SHA3-384 | `df4e59273b3acb7c4f18f313d83b091ce421839f5097d88b30e338f3a1a43a735039c777ee45611ab6c73ec562f259a9` |
| TLSH | `T1F3C43A07F8809F61C9C1357AF69F8298B3674BE9D7EA71039D185A353BC785A0F3A601` |
| SSDEEP | `12288:Vt10UFd/knSS0XwqQXvmuB1xWLSLCgBa+7yFExJZprvwDhmua8WjPY:Vt10UFqfqQXYeCg7yFExl/uTWjP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_75cdfdfa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75cdfdfa3c4a602503a83b6acb5c530b56145f864fae79baad4ede06284dbf5f"
    family = "Mirai"
    file_name = "tinybeacon_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:09"
  condition:
    hash.sha256(0, filesize) == "75cdfdfa3c4a602503a83b6acb5c530b56145f864fae79baad4ede06284dbf5f"
}
```

### Sample 29: `5dc1bd2c1046e526`

| Field | Value |
|---|---|
| SHA-256 | `5dc1bd2c1046e526966fe021c2c8f26691e6b2bde7c08a2db7fd48c3dacb213a` |
| Family label | `Mirai` |
| File name | `uw_bot_mips` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `03e46ce3bbd390c30adf3fcf7b112bc4` |
| SHA-1 | `41dfa62b2b93a356e22d4da0c10f04aa859b9574` |
| SHA-256 | `5dc1bd2c1046e526966fe021c2c8f26691e6b2bde7c08a2db7fd48c3dacb213a` |
| SHA3-384 | `417b002d9df1985b951d7d2a383f5051d7c5551394eed3da2337eb2823acfedb5e6e4d6653466bb53a55547c5bde399c` |
| TLSH | `T1CBB56C332F22CF39E794E77015B38651A7A528A229D5445CB36DC2187E61A4E2C1FFF8` |
| TELFHASH | `t114b01183c2200b8222ebfb202c0308e2000ab20aaf8b0a08ae08ca820a20800022008c` |
| SSDEEP | `24576:wWDAWOy/BEQvlxwRaLKunZ/J2eU4078ORdSrkpFkcwbe4h+RCNqaZPwof921yI6u:wWDAWOy/StOOvIuI84heMabLs50` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_5dc1bd2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5dc1bd2c1046e526966fe021c2c8f26691e6b2bde7c08a2db7fd48c3dacb213a"
    family = "Mirai"
    file_name = "uw_bot_mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:07"
  condition:
    hash.sha256(0, filesize) == "5dc1bd2c1046e526966fe021c2c8f26691e6b2bde7c08a2db7fd48c3dacb213a"
}
```

### Sample 30: `a74e6e16f0a4edbf`

| Field | Value |
|---|---|
| SHA-256 | `a74e6e16f0a4edbf9c5e509cde457353cc57193bf456d7b15de286865990909d` |
| Family label | `Gafgyt` |
| File name | `tinybeacon_mips` |
| File type | `elf` |
| First seen | `2026-12-01 15:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46646fff3e437f45fe27789775728803` |
| SHA-1 | `bee6f27697b8592ff3f9196edfe0c6100a75bb5f` |
| SHA-256 | `a74e6e16f0a4edbf9c5e509cde457353cc57193bf456d7b15de286865990909d` |
| SHA3-384 | `9a9bade9999f3b9765acba072bb4b93dac0208c92607693bcdbc578cea21f049a93f79f99cef8a712dad2bde6fa76105` |
| TLSH | `T17CD48D227711CF61D368C2B106F3CB544A9125A21AE346D66338D32CBF9066D797FEE8` |
| TELFHASH | `t1e9f0b418587823f4d385cd4d56ccff30e46250db55671eb7cd44ed9697a2943ae00c6c` |
| SSDEEP | `12288:SWGyMYua9tycG8wxdbuDJrgegvqWUR5IJVEQBPMQeXKf+77PTSfeCDJGd9Hp0gdY:tGyMPMt3wrygegvfUR5IJVEQlas+7T2T` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_030_a74e6e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a74e6e16f0a4edbf9c5e509cde457353cc57193bf456d7b15de286865990909d"
    family = "Gafgyt"
    file_name = "tinybeacon_mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:04"
  condition:
    hash.sha256(0, filesize) == "a74e6e16f0a4edbf9c5e509cde457353cc57193bf456d7b15de286865990909d"
}
```

### Sample 31: `8c7f234429d2abf2`

| Field | Value |
|---|---|
| SHA-256 | `8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69` |
| Family label | `njrat` |
| File name | `0098ae1771b9283883bf77b977d1db6b.exe` |
| File type | `exe` |
| First seen | `2026-12-01 15:50:07` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0098ae1771b9283883bf77b977d1db6b` |
| SHA-1 | `81c1d83087eb047cde245cb73bbc493d296187d4` |
| SHA-256 | `8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69` |
| SHA3-384 | `762ea8f43f0e9eb04953de4107bbf4c74620e0a5c2c3b75b0a8ee429e7314c3c384edb1b7b5b7937f3d049db8ae13f89` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1CEA2098E77A88614C3AD1A7409B2232447F1F68BC981DF4B1CD910DE6F236D06546EFD` |
| SSDEEP | `384:YW6EjUSlGXMWplaBoAfphsJ3mHaaOWQ+dcs//34LAZST/zy:p6+UqGXLplaXROc2WQuHqRy` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_031_8c7f2344
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69"
    family = "njrat"
    file_name = "0098ae1771b9283883bf77b977d1db6b.exe"
    file_type = "exe"
    first_seen = "2026-12-01 15:50:07"
  condition:
    hash.sha256(0, filesize) == "8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69"
}
```

### Sample 32: `4457ea54f9031985`

| Field | Value |
|---|---|
| SHA-256 | `4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6` |
| Family label | `unknown` |
| File name | `4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6.bin` |
| File type | `zip` |
| First seen | `2026-12-01 15:31:13` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `880dac5f58047317f58c09a9082f49a5` |
| SHA-1 | `084386666980cf8bfab37336ce5ce62fe9010345` |
| SHA-256 | `4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6` |
| SHA3-384 | `14b07525de50cdb4aff68feefc4b4200944d557dd19e20044003a2f95ce38d13ab56168ac0d8510f16013bc3ac358f5d` |
| TLSH | `T1ADA4231FE550EC0105CB34B6F010D5B4B9D3FEB0BB11264AC398766B3A99FD62C96636` |
| SSDEEP | `12288:s5jnVu3rKOJR2oY5eZ+focI55pOClCIpkZDGY:s5jnVM+OJR2q+m55pTJkz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_4457ea54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6"
    family = "unknown"
    file_name = "4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6.bin"
    file_type = "zip"
    first_seen = "2026-12-01 15:31:13"
  condition:
    hash.sha256(0, filesize) == "4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6"
}
```

### Sample 33: `b24cdef72f4bd494`

| Field | Value |
|---|---|
| SHA-256 | `b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b` |
| Family label | `unknown` |
| File name | `b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b.bin` |
| File type | `zip` |
| First seen | `2026-12-01 15:30:37` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1078e0183198959777a0143676789044` |
| SHA-1 | `ee29f5b14dce011c41c9130060c1c4f1423845f9` |
| SHA-256 | `b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b` |
| SHA3-384 | `e512a5a777e04f0add5b88939728010fb2ee90cb68000d563f58fd380b7b2d9206ee2543aa0717aa5d6bbc71ae00ebf9` |
| TLSH | `T1F8553387C17C18C84F3E06D7ABBF995C72288EFC100204766A6618AB253E75F87795DE` |
| SSDEEP | `24576:QMZioZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRg:QMZioZ9bq+MmMEL+hcjXHC/wnwdg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_b24cdef7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b"
    family = "unknown"
    file_name = "b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b.bin"
    file_type = "zip"
    first_seen = "2026-12-01 15:30:37"
  condition:
    hash.sha256(0, filesize) == "b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b"
}
```

### Sample 34: `2df59c39c3d2d88f`

| Field | Value |
|---|---|
| SHA-256 | `2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17` |
| Family label | `unknown` |
| File name | `2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17.bin` |
| File type | `zip` |
| First seen | `2026-12-01 15:30:17` |
| Reporter | `amirulcyber` |
| Tags | `smartloader, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38c00e3ce1fb37d66daf624ff471ca0b` |
| SHA-1 | `9725ca341e4c543a2ac87921fe9397a1e7e43e50` |
| SHA-256 | `2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17` |
| SHA3-384 | `0510e566b60705fda8b0beda9bb5c893ea246f46954b1dbb1ba21ff9058593206c56207a8e8e1483228debe1c4fcac13` |
| TLSH | `T1AB553387813C29884F3D0BB367FF955CA2248EFC100309675E2A9857363F79F866599B` |
| SSDEEP | `24576:GjqZmcpuuoZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRe:muoZ9bq+MmMEL+hcjXHC/wnwde` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_2df59c39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17"
    family = "unknown"
    file_name = "2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17.bin"
    file_type = "zip"
    first_seen = "2026-12-01 15:30:17"
  condition:
    hash.sha256(0, filesize) == "2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17"
}
```

### Sample 35: `c1d8171c7ba04c55`

| Field | Value |
|---|---|
| SHA-256 | `c1d8171c7ba04c559744b736e847e5bdde7803dd8f10ce026023c23bdd84de28` |
| Family label | `Mirai` |
| File name | `jett.s390x` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:50` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c83a86ea88df3bd06dcbd8c9dfbadce` |
| SHA-1 | `a26038ffe445f73b221db91ad588688f6ec76436` |
| SHA-256 | `c1d8171c7ba04c559744b736e847e5bdde7803dd8f10ce026023c23bdd84de28` |
| SHA3-384 | `3cc106216e0202839b9d3168ca362c0a3d0ba27a574f682f351a5fe5ebbca683ed3531ee97b3b0ca88deffa643adea58` |
| TLSH | `T13C755B937A24C9E9C4706937D2A6FBF0835B763A49D45B0D8C9CE72648B33418F25DB2` |
| SSDEEP | `24576:QucvTk1PDLqXdBP+Jaas/C+lPYDNLTV3B4:9cvTk9HqXdBPnNApT5B` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_c1d8171c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1d8171c7ba04c559744b736e847e5bdde7803dd8f10ce026023c23bdd84de28"
    family = "Mirai"
    file_name = "jett.s390x"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:50"
  condition:
    hash.sha256(0, filesize) == "c1d8171c7ba04c559744b736e847e5bdde7803dd8f10ce026023c23bdd84de28"
}
```

### Sample 36: `2bff3f5194d5500f`

| Field | Value |
|---|---|
| SHA-256 | `2bff3f5194d5500f0442d9998cb2c12f46e9f8b04e4e438d8b8c25f5ce4babf7` |
| Family label | `Mirai` |
| File name | `jett.x86_64` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:47` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9927f48114c96be9f162f3b8ebb86f02` |
| SHA-1 | `b23476281069703d41ac5f4492b7b47c89ce43c6` |
| SHA-256 | `2bff3f5194d5500f0442d9998cb2c12f46e9f8b04e4e438d8b8c25f5ce4babf7` |
| SHA3-384 | `2706c0dd4a44a9628b68286c928e8aca44d8015b41451ea999146fff47a8feb6fafb508406bc9898103f91a38cd20905` |
| TLSH | `T149858D16F6E364BDC09BC130435FD753A935F4A912327E7B26849A303E66E705B2DB22` |
| TELFHASH | `t1e152813509fa74b172c7c505f312e1b4bc3348b99df574a4262339caded5ac50d6a893` |
| SSDEEP | `49152:VT5CKncv9Eak+qZDkENrvfZPjEvrXOExbH:V13nclEFZDkOP4jXL7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_2bff3f51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bff3f5194d5500f0442d9998cb2c12f46e9f8b04e4e438d8b8c25f5ce4babf7"
    family = "Mirai"
    file_name = "jett.x86_64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:47"
  condition:
    hash.sha256(0, filesize) == "2bff3f5194d5500f0442d9998cb2c12f46e9f8b04e4e438d8b8c25f5ce4babf7"
}
```

### Sample 37: `ac78ea6e77791782`

| Field | Value |
|---|---|
| SHA-256 | `ac78ea6e77791782113f4b7c6dad5b5bdb11b86d5af7bbdcb6156feb30177457` |
| Family label | `Mirai` |
| File name | `jett.ppc64le` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:44` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cd26b11e9acb28a82c60eecef7ace636` |
| SHA-1 | `ca14395f10504bc9d4afcfe56385cdc922de6a14` |
| SHA-256 | `ac78ea6e77791782113f4b7c6dad5b5bdb11b86d5af7bbdcb6156feb30177457` |
| SHA3-384 | `2a9e454a4440c513e9d0f3554b448365462988aa44e0a5c3b4eaf0bca0308ed982230d14cf727b1556c817f8dda7fd8e` |
| TLSH | `T14C953A237248A792DF8A683F8496FE10B396B4C5165141577B80038FEB6672FCE4FA1D` |
| SSDEEP | `24576:z45Qn/fy8jAkoFwVqhsutnA7aFXNmSn7n7gCe:zyQvjpoaVrutA7aZNmS70` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_ac78ea6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac78ea6e77791782113f4b7c6dad5b5bdb11b86d5af7bbdcb6156feb30177457"
    family = "Mirai"
    file_name = "jett.ppc64le"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:44"
  condition:
    hash.sha256(0, filesize) == "ac78ea6e77791782113f4b7c6dad5b5bdb11b86d5af7bbdcb6156feb30177457"
}
```

### Sample 38: `ad673f8f3303d384`

| Field | Value |
|---|---|
| SHA-256 | `ad673f8f3303d3843e43b4e20f48fa24a3eab5e9022dda35a21fa9a13a64205f` |
| Family label | `Mirai` |
| File name | `jett.ppc` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `023fad42a96aebd92ebb2bf8603b32ee` |
| SHA-1 | `10011245f698d22d3d9a8d36b6f998a6b3bfd89f` |
| SHA-256 | `ad673f8f3303d3843e43b4e20f48fa24a3eab5e9022dda35a21fa9a13a64205f` |
| SHA3-384 | `1fe5efb8857cf3559d34e64a5c5695e0fb64644286da9c5f13db92f5b9f5adecae08c0a4c2394c89e95b109b9bfdc8b6` |
| TLSH | `T110855C42FB088A73CE530DF0597F03E9F354665244B5E22A1B0F6B232662A7AE5D734D` |
| SSDEEP | `49152:GPaCJPCsjumLBYFse9yJ7NBCVf47Jvh80yl:GPaCPCsjumLBYFse9yJ7NBCVA7z6l` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_ad673f8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad673f8f3303d3843e43b4e20f48fa24a3eab5e9022dda35a21fa9a13a64205f"
    family = "Mirai"
    file_name = "jett.ppc"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:42"
  condition:
    hash.sha256(0, filesize) == "ad673f8f3303d3843e43b4e20f48fa24a3eab5e9022dda35a21fa9a13a64205f"
}
```

### Sample 39: `2d1122806eaa86f9`

| Field | Value |
|---|---|
| SHA-256 | `2d1122806eaa86f92a476c4dea04c5d8004ba68f0eba69ddd8a604f48c6b53a6` |
| Family label | `Mirai` |
| File name | `jett.mips` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0992645fc6ed8c38ff1aba67c50501e4` |
| SHA-1 | `8b3c1291120e32f5050932860fd11303f417251b` |
| SHA-256 | `2d1122806eaa86f92a476c4dea04c5d8004ba68f0eba69ddd8a604f48c6b53a6` |
| SHA3-384 | `695bfb5078f0ded715d606a7608d8d6ecaefbfd8ae73c9c7619b6f686f10f996c4a6860484af1e92dba69527e7cd26f2` |
| TLSH | `T1E3756D236B218F58F321C27005F38E666AE9119717F685CA92FCD1243A90B5D685FFF8` |
| TELFHASH | `t1fcf1b0db297913a4b7985d4d46ddef318e5728ef2aa20c338e11d49de70bb825e20c19` |
| SSDEEP | `49152:KXYy5LyTUY8Sx45LkPym3K41U3nZsllllllllllllPlllllllllllcllAlPllllk:K4Us8qllllllllllllPlllllllllllc7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_039_2d112280
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d1122806eaa86f92a476c4dea04c5d8004ba68f0eba69ddd8a604f48c6b53a6"
    family = "Mirai"
    file_name = "jett.mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:39"
  condition:
    hash.sha256(0, filesize) == "2d1122806eaa86f92a476c4dea04c5d8004ba68f0eba69ddd8a604f48c6b53a6"
}
```

### Sample 40: `8de828f8b04e5d93`

| Field | Value |
|---|---|
| SHA-256 | `8de828f8b04e5d931ce70eb7eccce2a84190af1e53a30379b645a04de84bf9d2` |
| Family label | `Mirai` |
| File name | `jett.ppc64` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f19ddc22440a66f7fc2162ee5fc5a9b0` |
| SHA-1 | `17ca5409cb71e40999db36aefbc9afb9984d2ff6` |
| SHA-256 | `8de828f8b04e5d931ce70eb7eccce2a84190af1e53a30379b645a04de84bf9d2` |
| SHA3-384 | `389bb2337d258215df57a49b8303526ae5b52e82dfff7aec21a4b99bc5813f9cc6b69ed8c366025c5502e5e170d34e23` |
| TLSH | `T13D958E12FF481A76CF540AF056FB27B0F791246341F4C6322F082767596263AA8FBD99` |
| SSDEEP | `49152:CD/IlKqMmtW6wwCEnv8Y1T6Vv+LAzhdmP5cmqFdHefQI1jWjMMgz0C/A:CD/IlKqMmtW6wwCEnv8Y1T6Vv+LAzhdy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_8de828f8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8de828f8b04e5d931ce70eb7eccce2a84190af1e53a30379b645a04de84bf9d2"
    family = "Mirai"
    file_name = "jett.ppc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:36"
  condition:
    hash.sha256(0, filesize) == "8de828f8b04e5d931ce70eb7eccce2a84190af1e53a30379b645a04de84bf9d2"
}
```

### Sample 41: `7b43bc72ff59ea64`

| Field | Value |
|---|---|
| SHA-256 | `7b43bc72ff59ea6414a3adb78d3a253881fc8d849e71c7c3f5ba7ee8b3f18124` |
| Family label | `Mirai` |
| File name | `jett.mips64el` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `212ce301c0c315044822e67a9919fb03` |
| SHA-1 | `cd5207c9df730a2a6646396b12bd1493e984345a` |
| SHA-256 | `7b43bc72ff59ea6414a3adb78d3a253881fc8d849e71c7c3f5ba7ee8b3f18124` |
| SHA3-384 | `6662b6f0dd47bdf9ba4204c11c331527d967176de461a864cc22411f105c2e0f171e898cd1cf29f6f3fe9571614d9eb3` |
| TLSH | `T1EA756D92EF0D0F8AE4EFCF34853E51AB022D5D975661856DA7EC3E453E2E3990BC2409` |
| SSDEEP | `12288:otJ+EdV6e4tnGSdGrAdjAGX0Tw0n2AIb3Abi5TVb1EXHnROLxYo1gCyz47SR4PhW:atnD4KTw3EAVq3ROL51yNpndnPJgW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_7b43bc72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b43bc72ff59ea6414a3adb78d3a253881fc8d849e71c7c3f5ba7ee8b3f18124"
    family = "Mirai"
    file_name = "jett.mips64el"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:33"
  condition:
    hash.sha256(0, filesize) == "7b43bc72ff59ea6414a3adb78d3a253881fc8d849e71c7c3f5ba7ee8b3f18124"
}
```

### Sample 42: `a1ecfe05be3be927`

| Field | Value |
|---|---|
| SHA-256 | `a1ecfe05be3be927bc2ee5ebb52a1a31554fa45ddaf9868a8a60e5844aa25184` |
| Family label | `Mirai` |
| File name | `jett.armv5l` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d164fac1b820485615ad327a27e58ee2` |
| SHA-1 | `14aae69c044e743573e03f85f75121a9dc14e154` |
| SHA-256 | `a1ecfe05be3be927bc2ee5ebb52a1a31554fa45ddaf9868a8a60e5844aa25184` |
| SHA3-384 | `c1a36bb466b8cc11b00c50595f27382f38e30a218b8920abb9313d05ce0e0700f9d931ac8f977619684f8130ec8dda54` |
| TLSH | `T152551865F880DBA1C6C02ABAF75D43A873134775D2EB7105CA198B343BF786F0A7A641` |
| TELFHASH | `t181f0c0b289c81dec53e28605466b523b998171c525021113eb9d5bdfdc02f907464432` |
| SSDEEP | `24576:QyitGiUIk2tHy4UyqcrdUMLHPeQwLo9sWWdk3zK:b+A/kPfwLo9ox` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_042_a1ecfe05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1ecfe05be3be927bc2ee5ebb52a1a31554fa45ddaf9868a8a60e5844aa25184"
    family = "Mirai"
    file_name = "jett.armv5l"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:30"
  condition:
    hash.sha256(0, filesize) == "a1ecfe05be3be927bc2ee5ebb52a1a31554fa45ddaf9868a8a60e5844aa25184"
}
```

### Sample 43: `c215af91867dc68c`

| Field | Value |
|---|---|
| SHA-256 | `c215af91867dc68c25df022c3653c6146963f5bc5fda3a81e1c819a33262f8a7` |
| Family label | `Mirai` |
| File name | `jett.sh4` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cdb229f3d9c63b8b505f8833f8640e94` |
| SHA-1 | `475055c30363527360c1e6dd1299a1d975c686e9` |
| SHA-256 | `c215af91867dc68c25df022c3653c6146963f5bc5fda3a81e1c819a33262f8a7` |
| SHA3-384 | `28b312ffab2609f7c9bc652d4afafabd84a27504ba082b1075497c48704281cca43543c69003b3c517b5550b1d684e57` |
| TLSH | `T13F45BF53F521EDCBD0564AB41068D2300B0AEDE11323B5C4F6BAE3A91DA3A95FF593B1` |
| SSDEEP | `24576:9lBDul0eI+1EtjClQFR+R7m0qqJEFnvmn:5mm++Z8lqqJEFnvW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_c215af91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c215af91867dc68c25df022c3653c6146963f5bc5fda3a81e1c819a33262f8a7"
    family = "Mirai"
    file_name = "jett.sh4"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:27"
  condition:
    hash.sha256(0, filesize) == "c215af91867dc68c25df022c3653c6146963f5bc5fda3a81e1c819a33262f8a7"
}
```

### Sample 44: `ad0fbde98e900b0a`

| Field | Value |
|---|---|
| SHA-256 | `ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8` |
| Family label | `WannaCry` |
| File name | `ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8` |
| File type | `exe` |
| First seen | `2026-12-01 15:15:24` |
| Reporter | `pawscobbler` |
| Tags | `dionaea, exe, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88c3d4803a5f201d94b859b6187ae44e` |
| SHA-1 | `470ad1bdb6f9ac44165d39e18f5706355b77961e` |
| SHA-256 | `ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8` |
| SHA3-384 | `456b7c46d15b8bde6b1dddfeff3a611ad1e6c472ffedd30e4c71562b9fac73bbff4b5770748f5b052cd256fd7f22023e` |
| IMPHASH | `0cdadfa1098d845dd3b4cf92625b5f04` |
| TLSH | `T1FA362322E11451B5E09305F404EFAB26E2BF3C2413BB95CBAB54466A5C227E77B34F4B` |
| SSDEEP | `98304:DkDqPoBhz1aRxcSUDk36SAEdhvxWa9P59Uc/J:DkDqPe1Cxcxk3ZAEUadv` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_044_ad0fbde9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8"
    family = "WannaCry"
    file_name = "ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8"
    file_type = "exe"
    first_seen = "2026-12-01 15:15:24"
  condition:
    hash.sha256(0, filesize) == "ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8"
}
```

### Sample 45: `dec02d86bee59b75`

| Field | Value |
|---|---|
| SHA-256 | `dec02d86bee59b753c7960483ab7ff3cf2032949a52ab7b1d8a23d1f70454604` |
| Family label | `Mirai` |
| File name | `jett.mips64` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4cd3d6cdd9726fc29aa20f08ad9be1b4` |
| SHA-1 | `6ba20401a8725ab521892ea1a21b8397db367b47` |
| SHA-256 | `dec02d86bee59b753c7960483ab7ff3cf2032949a52ab7b1d8a23d1f70454604` |
| SHA3-384 | `2f4a4721775ceddaf9bb794b6f6ddbb3ce644ddf320f08ab102d06d51e4eb5e69d8f493cae10516f1a6930c32ac021ee` |
| TLSH | `T1D1759F6177464BBAFB794B304BF34274B6E9B11302F685AAC37726140B911AD6C2DECC` |
| SSDEEP | `24576:ZZLbaSSe692vWx2y4X6MM01apkR4IdgRhYEgrojOU5gSBp+yU5aW:ZZLmq6D2IkddwYEgi5gDyUg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_dec02d86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dec02d86bee59b753c7960483ab7ff3cf2032949a52ab7b1d8a23d1f70454604"
    family = "Mirai"
    file_name = "jett.mips64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:24"
  condition:
    hash.sha256(0, filesize) == "dec02d86bee59b753c7960483ab7ff3cf2032949a52ab7b1d8a23d1f70454604"
}
```

### Sample 46: `42ca430dfbc160c8`

| Field | Value |
|---|---|
| SHA-256 | `42ca430dfbc160c889205649b4f50d9ca6cd3a4e26b19397d16ecdea19f40162` |
| Family label | `Mirai` |
| File name | `jett.sparc64` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e83b2fd8b4b8f7ed332dbdcd8ad7164` |
| SHA-1 | `d256d8469494d062330e59b185cf1de43271bd2d` |
| SHA-256 | `42ca430dfbc160c889205649b4f50d9ca6cd3a4e26b19397d16ecdea19f40162` |
| SHA3-384 | `3710e568c7318059ab1b947689f10da0a269fb81e1bf9bbb0f3becd0a80a372bb4e7762270e28acc22d95d590b793dac` |
| TLSH | `T1A365AF61B7F2126AD140C23A8B75CBA17A4B578664F4430F8F628FCFDF261A15E858F4` |
| SSDEEP | `12288:fiSrQOTewL9v3elemleoBfuMdhjvVmHsbWp25F4QbUWoWNf0IRzyi+E24FmcCR08:fpTDCcURyhaqa4i+E/3Djrbe` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_42ca430d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42ca430dfbc160c889205649b4f50d9ca6cd3a4e26b19397d16ecdea19f40162"
    family = "Mirai"
    file_name = "jett.sparc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:21"
  condition:
    hash.sha256(0, filesize) == "42ca430dfbc160c889205649b4f50d9ca6cd3a4e26b19397d16ecdea19f40162"
}
```

### Sample 47: `cb44783981850a4f`

| Field | Value |
|---|---|
| SHA-256 | `cb44783981850a4f424fbc3e4d68923ae8341d550368dca230d5afb3d15f3b7b` |
| Family label | `Mirai` |
| File name | `jett.riscv64` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2893e282001ae9dc88debd4dda8add3` |
| SHA-1 | `432c4afaf61f5faaeaa6b4a1da2fbaa00ce662fd` |
| SHA-256 | `cb44783981850a4f424fbc3e4d68923ae8341d550368dca230d5afb3d15f3b7b` |
| SHA3-384 | `ce3eec4789ea8a77cdffab22ef541931e2aa703a5f3b65396ed29af5d6f875a0bbb70bb5503937fc5cabcd8e18ce9e0b` |
| TLSH | `T11A35F1A5CE20A33AC49982F594DB44D87370F4061741B70A1882FDBA7C6F538DF69AF6` |
| SSDEEP | `24576:D6dK7aJ1ykedLE/Lh++km9j8L+SPSio/mgDJ3KLiSbuWZHvrAMM:DBY1HAEt+iDcZC1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_cb447839
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb44783981850a4f424fbc3e4d68923ae8341d550368dca230d5afb3d15f3b7b"
    family = "Mirai"
    file_name = "jett.riscv64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:18"
  condition:
    hash.sha256(0, filesize) == "cb44783981850a4f424fbc3e4d68923ae8341d550368dca230d5afb3d15f3b7b"
}
```

### Sample 48: `9adc204960858027`

| Field | Value |
|---|---|
| SHA-256 | `9adc204960858027b1b9bcc2d04501d3e534eef9bef87194db7eaadb0720b6a1` |
| Family label | `Mirai` |
| File name | `jett.mipsel` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `320715adf007a84d546af48fbc0eaff1` |
| SHA-1 | `0f0251aaf77164fa5548cb20f489d21851e404e2` |
| SHA-256 | `9adc204960858027b1b9bcc2d04501d3e534eef9bef87194db7eaadb0720b6a1` |
| SHA3-384 | `be67050d25520b83bfe361d6bcb45e226321a611c6b2396250e7e657537835aff8c6e060fc4eb9385642969d4d50ace9` |
| TLSH | `T107755A02DF441FEBC8AFCD31853EC76B19ED9C9B02D5BA7950BC89497A4920A5BC748C` |
| SSDEEP | `24576:r5lvaGM3ISDrReqsfyJqvhg4arN8tUpdKkNTAZOVe377bTAObJTS:XTSfFsfVarN3DFdi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_9adc2049
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9adc204960858027b1b9bcc2d04501d3e534eef9bef87194db7eaadb0720b6a1"
    family = "Mirai"
    file_name = "jett.mipsel"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:15"
  condition:
    hash.sha256(0, filesize) == "9adc204960858027b1b9bcc2d04501d3e534eef9bef87194db7eaadb0720b6a1"
}
```

### Sample 49: `7ec104bf5c0481da`

| Field | Value |
|---|---|
| SHA-256 | `7ec104bf5c0481dabd7ece80edb1090362a55005cd7ffe8a970b6424428c00c7` |
| Family label | `Mirai` |
| File name | `jett.i686` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dd36468ff22c1561cd404ca75a7c819a` |
| SHA-1 | `bf694df09ac371e6f4e5da4cf3f6470f678a6ff7` |
| SHA-256 | `7ec104bf5c0481dabd7ece80edb1090362a55005cd7ffe8a970b6424428c00c7` |
| SHA3-384 | `45906731dc69ea6f54bff25ca2da9f1cf3bc95d83b933ac8283f8f5c09fc3d0cf079ebc3ebe5dc3e32225a6a001797da` |
| TLSH | `T1EE859E5AE783D4B1F22380B0024EDFB2096465365013E5EBFF852D6A7476B916B1A33F` |
| TELFHASH | `t165821ff225ae58ec63f099099b0f2a01dee6d93759e078b245f778c126b3e034e75874` |
| SSDEEP | `24576:tS2nJC3/gn3QE784nAVHp9yEq0747TU9z/Vfshinh0N36ZAgmknt2RDY4Qqdyn5V:t5Jmoe4zEyPUxVfshinhnCXz8QhY4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_7ec104bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ec104bf5c0481dabd7ece80edb1090362a55005cd7ffe8a970b6424428c00c7"
    family = "Mirai"
    file_name = "jett.i686"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:12"
  condition:
    hash.sha256(0, filesize) == "7ec104bf5c0481dabd7ece80edb1090362a55005cd7ffe8a970b6424428c00c7"
}
```

### Sample 50: `5d1c41b60b55d169`

| Field | Value |
|---|---|
| SHA-256 | `5d1c41b60b55d1691ed25a2b0610a11fa27cf0051a06dfee005f46cca7d32313` |
| Family label | `Mirai` |
| File name | `jett.m68k` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `845ad3c67b753e3167461cb80e8a84d9` |
| SHA-1 | `fcaf4e388d41115bf2aae3522077a1be92de3051` |
| SHA-256 | `5d1c41b60b55d1691ed25a2b0610a11fa27cf0051a06dfee005f46cca7d32313` |
| SHA3-384 | `1f37570ededcd88018e4b82b316c96f25b38cf6f809aa5dfca48d650a26eb25466e001cf6bed74f8a6c5d33213f219ba` |
| TLSH | `T17445CF92660C3D3FF193393E85828F026528DB9151C36F2721E9FA6A6A379351F3C646` |
| SSDEEP | `12288:NfoZN98ZcgKOVvtjBH8oQCmwXWg6H0mRFYzRR9Y6sxJSVP0Z5FApFD6ySCIGv+rO:6NCZcZOttjRMiXzts35Fk6yS7nglVDeC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_5d1c41b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d1c41b60b55d1691ed25a2b0610a11fa27cf0051a06dfee005f46cca7d32313"
    family = "Mirai"
    file_name = "jett.m68k"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:10"
  condition:
    hash.sha256(0, filesize) == "5d1c41b60b55d1691ed25a2b0610a11fa27cf0051a06dfee005f46cca7d32313"
}
```

### Sample 51: `03ada0e0f5fd6fe6`

| Field | Value |
|---|---|
| SHA-256 | `03ada0e0f5fd6fe6bfbdfe1bbb1ddaf93d26bf81f45091a2e0ef5884af751d9f` |
| Family label | `Mirai` |
| File name | `jett.aarch64` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `995739a83b279a71d9b49b09cd1556dc` |
| SHA-1 | `6c776df76dc5c3f1b0cae9c4aea11c52d70b1efb` |
| SHA-256 | `03ada0e0f5fd6fe6bfbdfe1bbb1ddaf93d26bf81f45091a2e0ef5884af751d9f` |
| SHA3-384 | `3cc20d8e855829d2e4710b9e52e79962444a75eb886b13633f04f4c4550ce2426f27d288b7d76c345ffa66a81a7c3fe1` |
| TLSH | `T10C658D59BA0E3D52D3CBF2BCDB8DC3A1B22B75A4D26350B37E43424D85929E9CAF1510` |
| SSDEEP | `24576:bb0PZyGuHjK/ysBwefqcftQXY2GLzvlY:cR/yg/ttLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_03ada0e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03ada0e0f5fd6fe6bfbdfe1bbb1ddaf93d26bf81f45091a2e0ef5884af751d9f"
    family = "Mirai"
    file_name = "jett.aarch64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:07"
  condition:
    hash.sha256(0, filesize) == "03ada0e0f5fd6fe6bfbdfe1bbb1ddaf93d26bf81f45091a2e0ef5884af751d9f"
}
```

### Sample 52: `d2df3d9840f029ef`

| Field | Value |
|---|---|
| SHA-256 | `d2df3d9840f029ef49e89d64acb6a2652c97de5e17ad1b44047aedfda9d32caa` |
| Family label | `Mirai` |
| File name | `jett.armv7l` |
| File type | `elf` |
| First seen | `2026-12-01 15:15:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63b22253cac86b75d47e6775b60b1270` |
| SHA-1 | `ea5b8795aacd4d5bb877a878360a4ec8f3e3b8d2` |
| SHA-256 | `d2df3d9840f029ef49e89d64acb6a2652c97de5e17ad1b44047aedfda9d32caa` |
| SHA3-384 | `ce9f5da0f3f4d8e53645912312e4739c77dbbcafb06bcdfd0296395d42aa44748a25b00aebfed0b75abb875b0bbaf9d8` |
| TLSH | `T1D425E156F2062E45CCCA91BE2C49C2964751EC6B32F39F4A5E9366FB383C9316B78350` |
| SSDEEP | `12288:iR3XyhmTSl6LOW7EXWYK3nENjRUDK1hnJ6LsG9CGtYPx13uflcDkxsG1A8peXKjy:i9fGgQXWPE4K1DGhYPx1eoK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_d2df3d98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2df3d9840f029ef49e89d64acb6a2652c97de5e17ad1b44047aedfda9d32caa"
    family = "Mirai"
    file_name = "jett.armv7l"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:04"
  condition:
    hash.sha256(0, filesize) == "d2df3d9840f029ef49e89d64acb6a2652c97de5e17ad1b44047aedfda9d32caa"
}
```

### Sample 53: `5c06ac30ea32c656`

| Field | Value |
|---|---|
| SHA-256 | `5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488` |
| Family label | `RemcosRAT` |
| File name | `USA0810374_-_INV_-_0001049108.pdf.vbs` |
| File type | `vbs` |
| First seen | `2026-12-01 14:44:55` |
| Reporter | `threatcat_ch` |
| Tags | `RemcosRAT, vbs` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `284e6067fbc51176574bb7ec7f42eaf5` |
| SHA-1 | `0a386370a4cfcb2094cfb12a1855950bad17c2b5` |
| SHA-256 | `5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488` |
| SHA3-384 | `f7f405b301fa6790a8f81d60ce5469b8344f76669aacf1830da925da61a063d2d261b3ded853e16b31769496cee8863a` |
| TLSH | `T1E2C413D83A889082E5B9475BDED309F5C2F41E2F29161C627D5CD6F83F72AA0E50FA10` |
| SSDEEP | `12288:wwGr0qCmgVHShtDiQxXevblO3+1YNJXcgXQvkECSaeKKgOL:6r0qCmQEtDrKlU++wkECSRKKv` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `vbs`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_053_5c06ac30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488"
    family = "RemcosRAT"
    file_name = "USA0810374_-_INV_-_0001049108.pdf.vbs"
    file_type = "vbs"
    first_seen = "2026-12-01 14:44:55"
  condition:
    hash.sha256(0, filesize) == "5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488"
}
```

### Sample 54: `de2460a3dd9df900`

| Field | Value |
|---|---|
| SHA-256 | `de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53` |
| Family label | `unknown` |
| File name | `de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53` |
| File type | `elf` |
| First seen | `2026-12-01 14:41:09` |
| Reporter | `anonymous` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2ac716f91d7006b78a10961927ffb8e5` |
| SHA-1 | `0c0edc269291d66131e1ce1e802990a56dae27ea` |
| SHA-256 | `de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53` |
| SHA3-384 | `5733ce245a790a5103dba22ddd30c5e9fa0ee374ff06c324135f559cd2aa44de6dabc6b9ea1e29c01d164a6b9ab8b49c` |
| TLSH | `T15972A705FED0D72FC2818235AB0F4B5177529A5457CD7707D208ABA01DFF6FA0ABA60A` |
| TELFHASH | `t189012c84c6f87e2f28f2db188c870e27d5c14ded5f987456c29b13a907dad4921138be` |
| SSDEEP | `384:K0IzkXbyLSbkX/XbcgGFwr6l+eEmHreM6/Dx4cNb:wkr8SW8FwGex4m` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_de2460a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53"
    family = "unknown"
    file_name = "de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53"
    file_type = "elf"
    first_seen = "2026-12-01 14:41:09"
  condition:
    hash.sha256(0, filesize) == "de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53"
}
```

### Sample 55: `81c1bfcf7f436084`

| Field | Value |
|---|---|
| SHA-256 | `81c1bfcf7f4360840a342e09a79feaaf2ad0ce0fe7b38062a9fa2f29da6fb519` |
| Family label | `unknown` |
| File name | `e-dekont.pdf.VBE` |
| File type | `vbe` |
| First seen | `2026-12-01 14:39:03` |
| Reporter | `lowmal3` |
| Tags | `vbe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f40a71b8e1982a81b4faeb38964fb9ec` |
| SHA-1 | `67f213a6feb19a23b1ec6b1550a9dbf9bb3b8ebe` |
| SHA-256 | `81c1bfcf7f4360840a342e09a79feaaf2ad0ce0fe7b38062a9fa2f29da6fb519` |
| SHA3-384 | `8836796025914d2db31fbc82a648ff83fd96c15be1bbbee8bf3f8d38be7a67b40e8b7978386dca6761fb6b312d46d861` |
| TLSH | `T1AEB3E1008DC43EB8EBBA921840FF151DE3F60A57182D5889FF1E4EC4AFB6B549787199` |
| SSDEEP | `1536:faziWOWwADiJgwwOVCK0qrPldsfF8NpMQUPK1wg3DQfnbmwWG9uqQQlSaXNoKTEx:CzFOWwADKFVCiddgQUPNGQfKG9JI0ron` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `vbe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_81c1bfcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81c1bfcf7f4360840a342e09a79feaaf2ad0ce0fe7b38062a9fa2f29da6fb519"
    family = "unknown"
    file_name = "e-dekont.pdf.VBE"
    file_type = "vbe"
    first_seen = "2026-12-01 14:39:03"
  condition:
    hash.sha256(0, filesize) == "81c1bfcf7f4360840a342e09a79feaaf2ad0ce0fe7b38062a9fa2f29da6fb519"
}
```

### Sample 56: `4ba9b3da3243a8c9`

| Field | Value |
|---|---|
| SHA-256 | `4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032` |
| Family label | `unknown` |
| File name | `4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032.bin` |
| File type | `zip` |
| First seen | `2026-12-01 14:33:15` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5390e38ab75b83d2e83a9afb21df76dc` |
| SHA-1 | `9c0ecc6c87b441a5939c7bc8f35ea016b6c7d26a` |
| SHA-256 | `4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032` |
| SHA3-384 | `a5d9c13fd5e3cf020a3e07088cbe5ee9dcbffdfaafc7de57688def46188a9d86e45547a22ed204fb539d6d35a4979d54` |
| TLSH | `T134A4231FE650EC0105CB34B6F010D5B4B9D3EEB0BB11264AC398766B3A99FD62C96636` |
| SSDEEP | `12288:45jnVu3rKOJR2oY5eZ+focI55pOClCIpkZLGI:45jnVM+OJR2q+m55pTJkH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_4ba9b3da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032"
    family = "unknown"
    file_name = "4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032.bin"
    file_type = "zip"
    first_seen = "2026-12-01 14:33:15"
  condition:
    hash.sha256(0, filesize) == "4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032"
}
```

### Sample 57: `d031b58e1169b214`

| Field | Value |
|---|---|
| SHA-256 | `d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118` |
| Family label | `unknown` |
| File name | `d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118` |
| File type | `elf` |
| First seen | `2026-12-01 14:31:31` |
| Reporter | `acidripp` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7da2b632936800476b6c9c668eee2881` |
| SHA-1 | `0df7bff149c926ff48146abb886d8eb5d80d8cee` |
| SHA-256 | `d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118` |
| SHA3-384 | `06595879f696939dcdeef48b420d5148de4d949f54355cec73d0a88bf04ed8fe8b55fe3b6082f7f6a23115cd6e21a933` |
| TLSH | `T13871BEA6AFE03B3FCC0DD8315199D68A03FD125E53996FB61350D404BF0668655C3E8C` |
| SSDEEP | `96:XakkHz/r+HSdDioOr3GNWKOwbDrO3aHh83NLxeUCv:VkHzKyAt3GNWKOwbDrTUO5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_d031b58e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118"
    family = "unknown"
    file_name = "d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118"
    file_type = "elf"
    first_seen = "2026-12-01 14:31:31"
  condition:
    hash.sha256(0, filesize) == "d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118"
}
```

### Sample 58: `2725d7bcac214e8d`

| Field | Value |
|---|---|
| SHA-256 | `2725d7bcac214e8dec0d986bd0893b815dc25d145294b115823b98f012b887db` |
| Family label | `unknown` |
| File name | `FACEITInstaller_64 (5).exe` |
| File type | `exe` |
| First seen | `2026-12-01 14:29:23` |
| Reporter | `Parper` |
| Tags | `berserk, dropper, exe, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c126ddc98a9c53f8d0ea08df80073c1` |
| SHA-1 | `f8f6bb290d9d51b6f532eaa609086cb9a387622d` |
| SHA-256 | `2725d7bcac214e8dec0d986bd0893b815dc25d145294b115823b98f012b887db` |
| SHA3-384 | `780c446ae0a4a299fe66c264977f658b374478e4116d138f74ede7c7ed842582678804cd422332bfb65a4c3ec9769fda` |
| IMPHASH | `2057790ae7855765d51bdc4142e62f9c` |
| TLSH | `T15358331191A0E468E2A9603CDB0FC63797357DEF8F719A8B67C57EA37E2344032652E4` |
| SSDEEP | `3145728:9xa8WWDmMJwL5rtHEYXPR7wZrZobN3jPqFRgFaNfi+MSg:LaSDmMJwj3XRiVONTPOgAfe` |
| ICON-DHASH | `30e88ea2b2cce8b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_2725d7bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2725d7bcac214e8dec0d986bd0893b815dc25d145294b115823b98f012b887db"
    family = "unknown"
    file_name = "FACEITInstaller_64 (5).exe"
    file_type = "exe"
    first_seen = "2026-12-01 14:29:23"
  condition:
    hash.sha256(0, filesize) == "2725d7bcac214e8dec0d986bd0893b815dc25d145294b115823b98f012b887db"
}
```

### Sample 59: `5b21c5dd775c864b`

| Field | Value |
|---|---|
| SHA-256 | `5b21c5dd775c864b270c19492e791f27d405e57a8078caea5b68ab179acfac1c` |
| Family label | `unknown` |
| File name | `NextGen_mParivahan.apk` |
| File type | `apk` |
| First seen | `2026-12-01 14:19:20` |
| Reporter | `Tuxxin` |
| Tags | `apk, dropper, e-challan, mParivahan, signed, SnoopyTriage` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d798b9e4f3436db2a75924e47c6d505` |
| SHA-1 | `68443a192f806db9eb456e4a93664e75bac9c446` |
| SHA-256 | `5b21c5dd775c864b270c19492e791f27d405e57a8078caea5b68ab179acfac1c` |
| SHA3-384 | `586c14f7e56dbb64fa3b7fb48174a53863a6197f32ebbd37d60af83bb5d690daf851ab6a45b23ba5595ce0d29df64ce4` |
| TLSH | `T1443633D03989253FC1938DB74185A76A7A3906436B08439C3E4F8A75CFCE742E29B776` |
| SSDEEP | `98304:BBQ+Zf0tEoLPTA76ImiFUvlewaE+I800ZY0ndwriDu4V3VInu/lxR2t:By+10tT92wdD0FDL3VInYDwt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_5b21c5dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b21c5dd775c864b270c19492e791f27d405e57a8078caea5b68ab179acfac1c"
    family = "unknown"
    file_name = "NextGen_mParivahan.apk"
    file_type = "apk"
    first_seen = "2026-12-01 14:19:20"
  condition:
    hash.sha256(0, filesize) == "5b21c5dd775c864b270c19492e791f27d405e57a8078caea5b68ab179acfac1c"
}
```

### Sample 60: `465aeb24d8986164`

| Field | Value |
|---|---|
| SHA-256 | `465aeb24d8986164538b79bb239950ab534820f84aa9f4b857c34fe3149414f8` |
| Family label | `Hajime` |
| File name | `.i` |
| File type | `elf` |
| First seen | `2026-12-01 14:19:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d3d37bf083317e10950431d3fdc78c7` |
| SHA-1 | `f1615ad4573266eeeddf5e234b32bef9d56666bb` |
| SHA-256 | `465aeb24d8986164538b79bb239950ab534820f84aa9f4b857c34fe3149414f8` |
| SHA3-384 | `715d3c0022c826780e533508dc1fdbb9582c382956cd5937bfeb5bd2fcb630d8bcdeb923f308bddb2b972361aefdcaab` |
| TLSH | `T11153120633AA2A7186714AF1E7FDBB8CF6492D688FF65C157C117968B93235C1CC891C` |
| SSDEEP | `1536:yYI0ARqw1qAEW67UIWi7M8gmfmJo0WgswnD6Efyq8Pxx:yYI0ARqw1qAEv7UIFM8oJorFquyjc` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_060_465aeb24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "465aeb24d8986164538b79bb239950ab534820f84aa9f4b857c34fe3149414f8"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-01 14:19:04"
  condition:
    hash.sha256(0, filesize) == "465aeb24d8986164538b79bb239950ab534820f84aa9f4b857c34fe3149414f8"
}
```

### Sample 61: `be7b1db676098886`

| Field | Value |
|---|---|
| SHA-256 | `be7b1db67609888663167c2801ccab9aefec7f39f0ad902c44ed77170774799a` |
| Family label | `unknown` |
| File name | `FACEITInstaller_64 (4).exe` |
| File type | `exe` |
| First seen | `2026-12-01 14:07:34` |
| Reporter | `Parper` |
| Tags | `berserk, exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2be02c0874054b69b512e70bffb842b3` |
| SHA-1 | `d1e4182f110864a3177e23c087d9066ceef40b31` |
| SHA-256 | `be7b1db67609888663167c2801ccab9aefec7f39f0ad902c44ed77170774799a` |
| SHA3-384 | `492e05b5b7b57e3f0119b792674a205bee5d028786896baefa6a0ae642c9e62e7b4618e7fb4003e92a0783fb61b66afd` |
| IMPHASH | `2057790ae7855765d51bdc4142e62f9c` |
| TLSH | `T16D58336511914230E07B8275EB9DE633DBB97DC70EA116970AEABE9B3DB30213450FE1` |
| SSDEEP | `3145728:y8g/kOp2HvJKXsCMJzuE1F/oxZ7eAPKiO9+C:VOdXsCIe7eAPO9T` |
| ICON-DHASH | `30e88ea2b2cce8b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_be7b1db6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be7b1db67609888663167c2801ccab9aefec7f39f0ad902c44ed77170774799a"
    family = "unknown"
    file_name = "FACEITInstaller_64 (4).exe"
    file_type = "exe"
    first_seen = "2026-12-01 14:07:34"
  condition:
    hash.sha256(0, filesize) == "be7b1db67609888663167c2801ccab9aefec7f39f0ad902c44ed77170774799a"
}
```

### Sample 62: `19bc6a0872507f5d`

| Field | Value |
|---|---|
| SHA-256 | `19bc6a0872507f5d2350c9f8bc5b5493e1e2cb43d58e4451f2f3e5e1b0ce23ef` |
| Family label | `unknown` |
| File name | `spider.aarch64` |
| File type | `elf` |
| First seen | `2026-12-01 14:02:05` |
| Reporter | `DoberGroup` |
| Tags | `aarch64, arm, arm64, elf, Katana, Mirai, Spider` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af47bffaae6acd3472275b3445a9a4c1` |
| SHA-1 | `3e5a35e878c3f6b2d81dd207696012ec11a3cb7c` |
| SHA-256 | `19bc6a0872507f5d2350c9f8bc5b5493e1e2cb43d58e4451f2f3e5e1b0ce23ef` |
| SHA3-384 | `baee9e434650c01196352fdc53a64ca06ae0fdb1853207a8db03e83799eef7033a39bfa5b773fefef15e9c455a441db9` |
| TLSH | `T156D47D9CEF0E7C12D28BF27C9D8A97A2B23776E48253D0A27D02132DD5635E4D6F1861` |
| SSDEEP | `12288:oM/k7pR4UTqvjOEcAY22pKRxeDRdb17biPsOWK:sV4jSGEKeDn17bGq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_19bc6a08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19bc6a0872507f5d2350c9f8bc5b5493e1e2cb43d58e4451f2f3e5e1b0ce23ef"
    family = "unknown"
    file_name = "spider.aarch64"
    file_type = "elf"
    first_seen = "2026-12-01 14:02:05"
  condition:
    hash.sha256(0, filesize) == "19bc6a0872507f5d2350c9f8bc5b5493e1e2cb43d58e4451f2f3e5e1b0ce23ef"
}
```

### Sample 63: `ac446b5d8710de13`

| Field | Value |
|---|---|
| SHA-256 | `ac446b5d8710de13b7949ecbc7af5097b7a33dd89e83209f640b7c4147918c04` |
| Family label | `unknown` |
| File name | `wrar591.exe` |
| File type | `exe` |
| First seen | `2026-12-01 14:01:18` |
| Reporter | `Hmmers` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `570f55d59e9e2416272407edf2c61b15` |
| SHA-1 | `f3ea474921c94b6b69795a0032d41960082680ec` |
| SHA-256 | `ac446b5d8710de13b7949ecbc7af5097b7a33dd89e83209f640b7c4147918c04` |
| SHA3-384 | `5b5c814d07fe85b6ffe15c10fbdc8bef0b1b928ca6a8a351a1cc53506881a75edf0d3fbd384227e12345b7d64af8b04b` |
| IMPHASH | `fcf1390e9ce472c7270447fc5c61a0c1` |
| TLSH | `T104D52302BE948573C6331A310974A7912D3DB8A02B5486DFB7985D6EEF355C0733ABA3` |
| SSDEEP | `49152:NaOBfJXAf3zSey3J86NOuv2CnqMJVEnSnks8pk+aBiuKgluykf+XNZKm3JgdOl:NaOBfK/zSey3J8vuvfdSSnks8SxTZlwu` |
| ICON-DHASH | `b3b3b371716b93b3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_ac446b5d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac446b5d8710de13b7949ecbc7af5097b7a33dd89e83209f640b7c4147918c04"
    family = "unknown"
    file_name = "wrar591.exe"
    file_type = "exe"
    first_seen = "2026-12-01 14:01:18"
  condition:
    hash.sha256(0, filesize) == "ac446b5d8710de13b7949ecbc7af5097b7a33dd89e83209f640b7c4147918c04"
}
```

### Sample 64: `9a3dff840695b9f8`

| Field | Value |
|---|---|
| SHA-256 | `9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e` |
| Family label | `Formbook` |
| File name | `9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e.exe` |
| File type | `exe` |
| First seen | `2026-12-01 13:58:27` |
| Reporter | `threatcat_ch` |
| Tags | `exe, FormBook, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9560e9a246001ff0bccdd5a8424418a5` |
| SHA-1 | `ec1de1dd23bc95635210545efc619bf8d2651a19` |
| SHA-256 | `9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e` |
| SHA3-384 | `12565084930d1b03b64c60f03000dc40665f10d3040267633923aab8c7aed28f5f9db11da03aaafa7511404523e9c2a7` |
| IMPHASH | `9be4f90f50c714bc00cc8beb2e137299` |
| TLSH | `T15985230DE845C6CACC72B471979296B225A57DECC5E0B65B72C82B7F6C311C0DA7F228` |
| SSDEEP | `49152:vyJ99WX+UTWkdmxh7MJSJCXpv8oaUO92MI+XKwLN2:vyJ99WOMWLuEspEO2t622` |
| ICON-DHASH | `e0e66ecebafefe5f` |

#### Technical Assessment

- The sample is tracked as `Formbook` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Formbook_064_9a3dff84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e"
    family = "Formbook"
    file_name = "9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e.exe"
    file_type = "exe"
    first_seen = "2026-12-01 13:58:27"
  condition:
    hash.sha256(0, filesize) == "9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e"
}
```

### Sample 65: `a56323ed010230e1`

| Field | Value |
|---|---|
| SHA-256 | `a56323ed010230e1b7229a1931d7594a3c3b580c0eb2f9c144b1b16a7bbf612b` |
| Family label | `Mirai` |
| File name | `spider.x86` |
| File type | `elf` |
| First seen | `2026-12-01 13:54:52` |
| Reporter | `DoberGroup` |
| Tags | `elf, Katana, Mirai, Spider, Torii, x32` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `542e2e9e65cc07881cc945f3e9069ef3` |
| SHA-1 | `2737873aa78cbfd55968a8de0d9e367a66ec7603` |
| SHA-256 | `a56323ed010230e1b7229a1931d7594a3c3b580c0eb2f9c144b1b16a7bbf612b` |
| SHA3-384 | `836f23110c2e190146ec21d9007b30869c34b6546edbdd5f5ebc7608f0141e93fc2bc2f2b5881e38f6204b9e7b8dbf22` |
| TLSH | `T11EC46D17EF52E933E11310F1539A9BB19871BA7558638883F3A07EB8DA306D1E61532F` |
| TELFHASH | `t1d30265b22afa0de827d09c05d64b1715ee1aea7748e035b749f3549633b2b434e72c71` |
| SSDEEP | `12288:NFS7VPMCCFPHsWNag3A6dl4+LTZdt1AbKO:NF0VMCCFPjafGTp1Ab` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_a56323ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a56323ed010230e1b7229a1931d7594a3c3b580c0eb2f9c144b1b16a7bbf612b"
    family = "Mirai"
    file_name = "spider.x86"
    file_type = "elf"
    first_seen = "2026-12-01 13:54:52"
  condition:
    hash.sha256(0, filesize) == "a56323ed010230e1b7229a1931d7594a3c3b580c0eb2f9c144b1b16a7bbf612b"
}
```

### Sample 66: `4397974da2ae5984`

| Field | Value |
|---|---|
| SHA-256 | `4397974da2ae59842617993ac11ae6b1689a1e8cd53d1bfe93384b98035455a9` |
| Family label | `Mirai` |
| File name | `spider.x86_64` |
| File type | `elf` |
| First seen | `2026-12-01 13:51:50` |
| Reporter | `DoberGroup` |
| Tags | `elf, Gafgyt, Katana, Mirai, Spider, Torii, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c09493368c3ff02ecdb55ccc4be3e09e` |
| SHA-1 | `768ea19909c023e2e9f7ebd2b789e78443b57b77` |
| SHA-256 | `4397974da2ae59842617993ac11ae6b1689a1e8cd53d1bfe93384b98035455a9` |
| SHA3-384 | `b45c415df9de1e926aa87e95b4d915b902eaa71741f48af4bc1e032984e313f1a8648c2fef81de0e4bb5b6c939433cd3` |
| TLSH | `T143B48C03BB8198FFC4D7D1B48BEFA2275921F88E0931764A77A47D912E26FD02719B41` |
| TELFHASH | `t15ae173342cb6342d32d786667303c1ac9d320d29afe674f46da364d9dedb6c14cb2812` |
| SSDEEP | `12288:B+1/1Ubh2IGb7BdLfrzbcBbE/dL1abIE:B+91Ubh27bnfrwgZ1ab` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_4397974d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4397974da2ae59842617993ac11ae6b1689a1e8cd53d1bfe93384b98035455a9"
    family = "Mirai"
    file_name = "spider.x86_64"
    file_type = "elf"
    first_seen = "2026-12-01 13:51:50"
  condition:
    hash.sha256(0, filesize) == "4397974da2ae59842617993ac11ae6b1689a1e8cd53d1bfe93384b98035455a9"
}
```

### Sample 67: `692f31761a7225c8`

| Field | Value |
|---|---|
| SHA-256 | `692f31761a7225c806666aaf48508d7172658d123d4ccd042b0bbc07139aa224` |
| Family label | `LummaStealer` |
| File name | `210F41A97D09992227BC531B3BF00056.exe` |
| File type | `exe` |
| First seen | `2026-12-01 13:40:10` |
| Reporter | `abuse_ch` |
| Tags | `exe, LummaStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `210f41a97d09992227bc531b3bf00056` |
| SHA-1 | `ea788e59372f3b8e75adc9026f7cff31acdf49dd` |
| SHA-256 | `692f31761a7225c806666aaf48508d7172658d123d4ccd042b0bbc07139aa224` |
| SHA3-384 | `0cd07243de54d2bfcb7bfaf8a3e05e0133557ca1ce2bd12b98152939d889985abd14eb3dcb70f86b8a3a7766359052c6` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T18F95BF153F44CA11D5BA523AC2EB401443F4BEC33B32E61B7FE9269C45613EA5A4E4EE` |
| SSDEEP | `24576:p0Zi3zHTCTBEwtkZTdT33AsDOHVVdFnvNNypzAe63zHN:p0A7TvTHD6LZvN8pzA37` |
| ICON-DHASH | `78fcf0f0f8c8c8f8` |

#### Technical Assessment

- The sample is tracked as `LummaStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_LummaStealer_067_692f3176
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "692f31761a7225c806666aaf48508d7172658d123d4ccd042b0bbc07139aa224"
    family = "LummaStealer"
    file_name = "210F41A97D09992227BC531B3BF00056.exe"
    file_type = "exe"
    first_seen = "2026-12-01 13:40:10"
  condition:
    hash.sha256(0, filesize) == "692f31761a7225c806666aaf48508d7172658d123d4ccd042b0bbc07139aa224"
}
```

### Sample 68: `e3df475b46b4884a`

| Field | Value |
|---|---|
| SHA-256 | `e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d` |
| Family label | `DairininStealer` |
| File name | `e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d` |
| File type | `exe` |
| First seen | `2026-12-01 13:39:15` |
| Reporter | `Threatray` |
| Tags | `DairininStealer, exe, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4f7a1166bf53eb9f608d5007b42f48c5` |
| SHA-1 | `f3fb8898cc4e314d29f2ae6c58cd5869f4c7c449` |
| SHA-256 | `e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d` |
| SHA3-384 | `d20fbc49fed343b157d29799d3fde98603c8ec234c78bb121882d7e105c2dcab64f477d84f515a1aaa17a0bd68e1f0d1` |
| IMPHASH | `8bb9cb7df4e43dd981f69dfe2a1c8a6a` |
| TLSH | `T103864941FEC751F1E90318724197B26F63345E058B29DBE7EB487F2AF93B6921836209` |
| SSDEEP | `98304:Apsc6NecVTBIRv81y48z1WRHDFLDYqXf/WNbJKpvQwnGJPEeDkWt2j:Aakp1yH3f/oJKJnGJMeIWt2j` |

#### Technical Assessment

- The sample is tracked as `DairininStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DairininStealer_068_e3df475b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d"
    family = "DairininStealer"
    file_name = "e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:15"
  condition:
    hash.sha256(0, filesize) == "e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d"
}
```

### Sample 69: `62b9746160f7446d`

| Field | Value |
|---|---|
| SHA-256 | `62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631` |
| Family label | `ZukStealer` |
| File name | `62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631` |
| File type | `exe` |
| First seen | `2026-12-01 13:39:14` |
| Reporter | `Threatray` |
| Tags | `exe, stealer, ZukStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d04c5c99722aeed78edc818ec64dc29` |
| SHA-1 | `6cc64202b24790d28690be3fdfc8a0223cfcf946` |
| SHA-256 | `62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631` |
| SHA3-384 | `f31c53d39e10b4422383baa9577f6bc0465a52d674c18ea65059bd8fc6354ace7ad6c129943f18eba091576fa7266770` |
| IMPHASH | `df2693bc1549e575bc81a53daff7fcf8` |
| TLSH | `T16E25F803E6B28295C469CD39C74BE233B772BC88492872677BC55E127D72B90B32E715` |
| SSDEEP | `12288:LPdro583Yq6xp3pRDO8XWC+n75RSX4UgYxQ:LPdro583URDO8XWdn75Re4UgYi` |

#### Technical Assessment

- The sample is tracked as `ZukStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ZukStealer_069_62b97461
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631"
    family = "ZukStealer"
    file_name = "62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:14"
  condition:
    hash.sha256(0, filesize) == "62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631"
}
```

### Sample 70: `5acb73a6ba0eddaa`

| Field | Value |
|---|---|
| SHA-256 | `5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b` |
| Family label | `QanakiRAT` |
| File name | `5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b` |
| File type | `exe` |
| First seen | `2026-12-01 13:39:13` |
| Reporter | `Threatray` |
| Tags | `exe, QanakiRAT, rat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fab7979462c09aff89237040f181d2ca` |
| SHA-1 | `8416087dc3b602ac95edfc809964776ddfeed6af` |
| SHA-256 | `5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b` |
| SHA3-384 | `ead1da50de8bfe94177d96664b1781edeabd3e40121ef127044be19daba3ac4c6dd3dbb2ac7e3a0934c06dcf83c584c6` |
| IMPHASH | `9a59dab3e74f03d3d5cea0a71f996980` |
| TLSH | `T151E5D067E77348ECC59FC174939396B2AD30BC290134B86E1AA8D7213F16E509F6EB14` |
| SSDEEP | `49152:zYDJ1bvsYQrOXi2xeS4mv0sddMoyVy9KtPtgj1qNUsck2aax:EV1zAOXi2xeUdSoyVHPta1q6sx2aa` |

#### Technical Assessment

- The sample is tracked as `QanakiRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QanakiRAT_070_5acb73a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b"
    family = "QanakiRAT"
    file_name = "5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:13"
  condition:
    hash.sha256(0, filesize) == "5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b"
}
```

### Sample 71: `d02f1b968f20a2a1`

| Field | Value |
|---|---|
| SHA-256 | `d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a` |
| Family label | `FabricGuardLoader` |
| File name | `d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a` |
| File type | `exe` |
| First seen | `2026-12-01 13:39:10` |
| Reporter | `Threatray` |
| Tags | `exe, FabricGuardLoader, loader` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `571a9b1d05709dd5e3c4ba20fbed43f5` |
| SHA-1 | `736770b1b8f16ff4557245822573cf48b913a807` |
| SHA-256 | `d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a` |
| SHA3-384 | `ae69230ec5bc52d7cfa1862bd65d76c289a61beb0cdf33194e69b066b613b8e2ecfd4c4a8353f0f1028d8f49441f6033` |
| IMPHASH | `7f98bda3552ac680200501fc76dba05d` |
| TLSH | `T15CC50105E6A401FDD07AC138CE5B4507F7B2784643359AEB07918A6A1FE7BE05E3EB21` |
| SSDEEP | `49152:961GAQ/lfmcEcNpMleB90B2Kx6NpRbgWOBu8mjqoP:DP` |
| ICON-DHASH | `f4f8f86ccccc60d0` |

#### Technical Assessment

- The sample is tracked as `FabricGuardLoader` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FabricGuardLoader_071_d02f1b96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a"
    family = "FabricGuardLoader"
    file_name = "d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:10"
  condition:
    hash.sha256(0, filesize) == "d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a"
}
```

### Sample 72: `1a8ea1b940ff4b9f`

| Field | Value |
|---|---|
| SHA-256 | `1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a` |
| Family label | `HellHookBot` |
| File name | `1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a` |
| File type | `exe` |
| First seen | `2026-12-01 13:39:09` |
| Reporter | `Threatray` |
| Tags | `exe, HellHookBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc0a85264a7ff146ce12bbbde622e2a0` |
| SHA-1 | `a92142c530656f1bb65e3b480f170dd7495ada11` |
| SHA-256 | `1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a` |
| SHA3-384 | `c62c52819697f3d125a8fd7ce1878eedad53cca312489f8f12692e568fc1c6b84a2d85eef8968f029d2444e3f365f514` |
| IMPHASH | `80bb3ce6c9b32664c91ff9bbbdc2b96e` |
| TLSH | `T19F56AF53E68708F8C5A7E374818BA337A734BD748631EF7B6B54CA311E236806E5A711` |
| SSDEEP | `98304:egdg+HDVg9PRwQZZuMY9jcTcGRawolHN6U3l6elsidK8XF:egdg+cPRwQA9wTxlolHcOlH` |
| ICON-DHASH | `10ccf0f0b2b27008` |

#### Technical Assessment

- The sample is tracked as `HellHookBot` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_HellHookBot_072_1a8ea1b9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a"
    family = "HellHookBot"
    file_name = "1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:09"
  condition:
    hash.sha256(0, filesize) == "1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a"
}
```

### Sample 73: `a6f93494e777a99f`

| Field | Value |
|---|---|
| SHA-256 | `a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9` |
| Family label | `unknown` |
| File name | `a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9` |
| File type | `exe` |
| First seen | `2026-12-01 13:39:09` |
| Reporter | `Threatray` |
| Tags | `exe, SstealStealer, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6dbfb9cb3366856385908c1e5203a898` |
| SHA-1 | `28d2a3f0ccd22075a2bbfff8df6775eedbdcec41` |
| SHA-256 | `a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9` |
| SHA3-384 | `fdea84c5a570bee5b297b8c8538f164c31b7ca1560918a481e09e4cbc1c18cc1de0ff724d558f91e76fa1acdcd3bf332` |
| TLSH | `T199645B48F3A89A21C9AF0B79E4B7C1430E71A241CA36D71F0ED994D40E4578A674B7FB` |
| SSDEEP | `6144:RTb+SIoJSUObl3rQjSGHZbDLJSYMUObl3rQjSGHZb0:RH+SApBGJD89pBGJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_a6f93494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9"
    family = "unknown"
    file_name = "a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:09"
  condition:
    hash.sha256(0, filesize) == "a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9"
}
```

### Sample 74: `754cf65555f85e22`

| Field | Value |
|---|---|
| SHA-256 | `754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74` |
| Family label | `unknown` |
| File name | `754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74.bin` |
| File type | `zip` |
| First seen | `2026-12-01 13:32:28` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2bc2cda0360c7980e5e9de3a98a93915` |
| SHA-1 | `9f947e48f90af4f2710fcbe0c9887eea68708346` |
| SHA-256 | `754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74` |
| SHA3-384 | `d9604892a9bc3c5c222f5756dab0d3b17bd3d373a4fa70611767ccedc903da8128c862d5fecf20be96c0573b6fcc47e8` |
| TLSH | `T180A4231FE550EC0105CB34B6F010D5B4B9D3FEB0BB11264AC398726B3A99FD66C96636` |
| SSDEEP | `12288:G5jnVu3rKOJR2oY5eZ+focI55pOClCIpkZDGS:G5jnVM+OJR2q+m55pTJkd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_754cf655
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74"
    family = "unknown"
    file_name = "754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74.bin"
    file_type = "zip"
    first_seen = "2026-12-01 13:32:28"
  condition:
    hash.sha256(0, filesize) == "754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74"
}
```

### Sample 75: `7e4f47c8ed43cbc3`

| Field | Value |
|---|---|
| SHA-256 | `7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326` |
| Family label | `unknown` |
| File name | `7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326.bin` |
| File type | `js` |
| First seen | `2026-12-01 13:32:09` |
| Reporter | `amirulcyber` |
| Tags | `devpopper, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `583059a95ee14fbdca0589525e6777fb` |
| SHA-1 | `23ecc5488986a90e9610bba5905907abeafb4374` |
| SHA-256 | `7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326` |
| SHA3-384 | `4bfabeccd84f6d24eaae4e32c26610a2a395a7226e182d2ef7f0f02f42aaec1b88f4ae5a2128f34f25829b8909e91f6f` |
| TLSH | `T16C0373986D91B4E1E34A1521A82D3D05E2379636CECF328C2068B7D43DE7B1C9E6ED74` |
| SSDEEP | `768:Sa8YJDAgINLBNQiic/ZgiWBUA37LMfCMKypW0Tn1v7ZnqdsZAbfy:Sa7JDNOLBXLrWBUW7LMfCZypW4n1XZAG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_7e4f47c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326"
    family = "unknown"
    file_name = "7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326.bin"
    file_type = "js"
    first_seen = "2026-12-01 13:32:09"
  condition:
    hash.sha256(0, filesize) == "7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326"
}
```

### Sample 76: `bd1d5471c1e14fab`

| Field | Value |
|---|---|
| SHA-256 | `bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b` |
| Family label | `unknown` |
| File name | `bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b.bin` |
| File type | `zip` |
| First seen | `2026-12-01 13:31:52` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `545d237dfd83df3891fa6ca48a673f6f` |
| SHA-1 | `f4f2aa902cdb7c4162b22e4b5a50783d3670c596` |
| SHA-256 | `bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b` |
| SHA3-384 | `7d2468c1e34815c3f1100e99d3afdd5ea3c081f1bef2fa430b0aefd25e275900485294e090e85266132eb36463530c37` |
| TLSH | `T1E25533DB807C14C44F7E0A62A7BF906CA1248DFC20050C776AA985F7653E79FC9619AF` |
| SSDEEP | `24576:0f1pO4goZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaR4:GO4goZ9bq+MmMEL+hcjXHC/wnwd4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_bd1d5471
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b"
    family = "unknown"
    file_name = "bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b.bin"
    file_type = "zip"
    first_seen = "2026-12-01 13:31:52"
  condition:
    hash.sha256(0, filesize) == "bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b"
}
```

### Sample 77: `d5667bd141548a92`

| Field | Value |
|---|---|
| SHA-256 | `d5667bd141548a9279e5db64c7bc1b96716f4f14a3af37d23d6ac816aad05e39` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 13:29:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e7f5347e1c2f67dec1626b12542ff4b1` |
| SHA-1 | `2482e76a54bccaff81d45933153db2c86eff8169` |
| SHA-256 | `d5667bd141548a9279e5db64c7bc1b96716f4f14a3af37d23d6ac816aad05e39` |
| SHA3-384 | `eed907da4dcd1f98741d5e525fbe535a87c054ba74fa5a8c5cd584da53606f3c652aa3d331aed56c24899ec1674af9b5` |
| TLSH | `T1BE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSZ:SDjxB4m5n8XlaPWi+d+a4TjxQP47` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_077_d5667bd1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5667bd141548a9279e5db64c7bc1b96716f4f14a3af37d23d6ac816aad05e39"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 13:29:03"
  condition:
    hash.sha256(0, filesize) == "d5667bd141548a9279e5db64c7bc1b96716f4f14a3af37d23d6ac816aad05e39"
}
```

### Sample 78: `7677c77d7fb24b80`

| Field | Value |
|---|---|
| SHA-256 | `7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57` |
| Family label | `unknown` |
| File name | `7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57` |
| File type | `elf` |
| First seen | `2026-12-01 13:18:12` |
| Reporter | `honeyglass` |
| Tags | `elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `790ff97e1c15a89f24ae09acc5ec8bc5` |
| SHA-1 | `5b61e5cbd79ff8b935890c7ac84d28205e98dcc5` |
| SHA-256 | `7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57` |
| SHA3-384 | `b080bedaf577fd329c5332c398509ace94af7e812a18b5dc9cfe168d7b4812ace4b7428256439694a363178fd941980a` |
| TLSH | `T18874076B6CB550F4C0FEE0358667F612BDB2305507383BE72EA086610F26FE165B8B59` |
| TELFHASH | `t1fbc117b5087d38b5baaac910b352b578a63315e262ec35b15533e890efc1f801ce6c77` |
| SSDEEP | `6144:IkGsOTA8BiAFH5byYAaH0LAyzAfcgjf0r6z/wM6yJLdbfP0DGhuA:DDOTRBia5bVArAWABXzND7P0DTA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_7677c77d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57"
    family = "unknown"
    file_name = "7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57"
    file_type = "elf"
    first_seen = "2026-12-01 13:18:12"
  condition:
    hash.sha256(0, filesize) == "7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57"
}
```

### Sample 79: `e9d0f75faaf0c278`

| Field | Value |
|---|---|
| SHA-256 | `e9d0f75faaf0c2785f5706a21813ce5221636a2a3f0dc433108aa4281e287b8d` |
| Family label | `unknown` |
| File name | `macho_e9d0f75faaf0.bin` |
| File type | `macho` |
| First seen | `2026-12-01 13:18:02` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e02e7321a8be264253b9e49aa84f6469` |
| SHA-1 | `9e8cb8558c060ded6d3e28d3740a5bcae48b84e1` |
| SHA-256 | `e9d0f75faaf0c2785f5706a21813ce5221636a2a3f0dc433108aa4281e287b8d` |
| SHA3-384 | `3330f80edb9087e3544b79ea728be6a19d58830e3d45c3e694a70af58c764d5f2a30a9d664c1473f996731c72fcae7c0` |
| TLSH | `T1BF46231446BB1175FE04283268002B9464A11EC25C6CFEFA1B75DF627F3360BE667EE6` |
| SSDEEP | `49152:Ytc4yMPTIRpyrLiQ/G97ZOXFAQDzXra54tUfjECEXA/2JL+cROigO4aIctj47lU/:YzyKRlHgi9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_e9d0f75f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9d0f75faaf0c2785f5706a21813ce5221636a2a3f0dc433108aa4281e287b8d"
    family = "unknown"
    file_name = "macho_e9d0f75faaf0.bin"
    file_type = "macho"
    first_seen = "2026-12-01 13:18:02"
  condition:
    hash.sha256(0, filesize) == "e9d0f75faaf0c2785f5706a21813ce5221636a2a3f0dc433108aa4281e287b8d"
}
```

### Sample 80: `379d12ef3232e827`

| Field | Value |
|---|---|
| SHA-256 | `379d12ef3232e827e2d09e2ee51b71fd8848aec6035e8ff1dc09aa2802c8794f` |
| Family label | `unknown` |
| File name | `SystemHelper.exe` |
| File type | `exe` |
| First seen | `2026-12-01 12:54:37` |
| Reporter | `smica83` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5ef7a882e37c6228df8aaba32187de64` |
| SHA-1 | `ac9d8d200532fc61fed1dfcbc9d105b31309625b` |
| SHA-256 | `379d12ef3232e827e2d09e2ee51b71fd8848aec6035e8ff1dc09aa2802c8794f` |
| SHA3-384 | `2e30df6045a7a8d6da72c516c310a34e0136d9caafc79be33be047275c1e67d20be4bef81f2c6f0162695ce049c48ced` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T1B5B69C03EC5559E9C1ADA270CAB696537B31BC490B3263D71B60F2386E73BC0ADB9354` |
| SSDEEP | `98304:pZ5naIEFTZAaj1NGRgKEU5UqW1D5R6dUG87hM7FK9nqI6EFyEvhLNHTwbA4dvy:5a7x+aRNbXu70DvJGMhi4nD99JxHTQA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_379d12ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "379d12ef3232e827e2d09e2ee51b71fd8848aec6035e8ff1dc09aa2802c8794f"
    family = "unknown"
    file_name = "SystemHelper.exe"
    file_type = "exe"
    first_seen = "2026-12-01 12:54:37"
  condition:
    hash.sha256(0, filesize) == "379d12ef3232e827e2d09e2ee51b71fd8848aec6035e8ff1dc09aa2802c8794f"
}
```

### Sample 81: `f7cde07df32b60c9`

| Field | Value |
|---|---|
| SHA-256 | `f7cde07df32b60c9aac2e598bf19efce8247a4d1348d96b64f744d55bed02130` |
| Family label | `unknown` |
| File name | `f7cde07df32b60c9.html` |
| File type | `html` |
| First seen | `2026-12-01 12:48:21` |
| Reporter | `SamuelScheit` |
| Tags | `exploit-loader, html` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41c05ed03c038f5e8e2f003af719705a` |
| SHA-1 | `0efd5232fa96ebd1ade2d41fb5ec13411b042a9f` |
| SHA-256 | `f7cde07df32b60c9aac2e598bf19efce8247a4d1348d96b64f744d55bed02130` |
| SHA3-384 | `fe9c78796bc7d6b90aad4b03ccf780db9dd2e31187a692517bda87dcf8b4366613b79d142361d77990fea042478fca9d` |
| TLSH | `T1E2E1E8CA762CBA3F83C133BD243E7508E63DE5752A8880F5FD8DE51135A14584722EB9` |
| SSDEEP | `192:y3+kf8Fm6+FNXa7hqyKBY9754Etak7q/r7s0Z:yukmR57EyKBY9754E74L` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `html`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_f7cde07d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7cde07df32b60c9aac2e598bf19efce8247a4d1348d96b64f744d55bed02130"
    family = "unknown"
    file_name = "f7cde07df32b60c9.html"
    file_type = "html"
    first_seen = "2026-12-01 12:48:21"
  condition:
    hash.sha256(0, filesize) == "f7cde07df32b60c9aac2e598bf19efce8247a4d1348d96b64f744d55bed02130"
}
```

### Sample 82: `6dd62e01aa07467b`

| Field | Value |
|---|---|
| SHA-256 | `6dd62e01aa07467bc44f9646e2d7e02dd5ec196ff4e53159340c95bd5867cac0` |
| Family label | `Mirai` |
| File name | `Yboats.arm7` |
| File type | `elf` |
| First seen | `2026-12-01 12:48:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `08bce18f6940aefd51a4cf15869c9fcd` |
| SHA-1 | `8cc9faccfa94602d7c9a65d9cdcb2560526f47e1` |
| SHA-256 | `6dd62e01aa07467bc44f9646e2d7e02dd5ec196ff4e53159340c95bd5867cac0` |
| SHA3-384 | `b5170c68f4fc14d8c7798a4bb25bf1cc2c18b0054112c8a8beea3c152ff7a426ad86002f067d5d322b9bdfe097a5e167` |
| TLSH | `T1AFC3195AF490DA72C6C136BAFA4D439C332317F8D3D9B106DE106F3936DE45A0A3A946` |
| TELFHASH | `t1f8f02e46dfbd59fdf9929a619fa190065e6832de2f0121720fadea76dc424c1712cc33` |
| SSDEEP | `1536:TzC3VBV4TEGY+PVPOi0gvy5ZJq7jXiGumw7JchY0O1bFND1XmzhI6fccg5wH9OmA:Ta63Q5ZCwR1bFND1ihISWkdm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_6dd62e01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6dd62e01aa07467bc44f9646e2d7e02dd5ec196ff4e53159340c95bd5867cac0"
    family = "Mirai"
    file_name = "Yboats.arm7"
    file_type = "elf"
    first_seen = "2026-12-01 12:48:03"
  condition:
    hash.sha256(0, filesize) == "6dd62e01aa07467bc44f9646e2d7e02dd5ec196ff4e53159340c95bd5867cac0"
}
```

### Sample 83: `f744611700fb5109`

| Field | Value |
|---|---|
| SHA-256 | `f744611700fb51094f72b513fb7d19a312c457bb1996574e53dedcca76c12b03` |
| Family label | `Mirai` |
| File name | `main_nr` |
| File type | `elf` |
| First seen | `2026-12-01 12:46:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db695c1ad137c2d121eebb7ae1b9f772` |
| SHA-1 | `8c574282c42654366487e2aa515e6037a7bb7d8c` |
| SHA-256 | `f744611700fb51094f72b513fb7d19a312c457bb1996574e53dedcca76c12b03` |
| SHA3-384 | `07742c75cba9bfd8b4227573f2b78855cf8fc9f855f563eaa34ddf53187919c74388090943e21d32e466f13bb391c072` |
| TLSH | `T104257D2EB2B3B5BCD007C03447DBCAA29535B47522222D7B26C4DA353DA6DE11369B73` |
| TELFHASH | `t1a9c16f304bf974b0a6ebc922b312f1794972249767fc36b41a266dd4dfc5f800d5682b` |
| SSDEEP | `12288:n6JuRolNgiSXJy9AdKHivqk3SiflhNlwZml9XMGvTmQpkqJcnnDayUTvvHX:6JualNgiwJ+zkXX1v9pk/Sv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_f7446117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f744611700fb51094f72b513fb7d19a312c457bb1996574e53dedcca76c12b03"
    family = "Mirai"
    file_name = "main_nr"
    file_type = "elf"
    first_seen = "2026-12-01 12:46:05"
  condition:
    hash.sha256(0, filesize) == "f744611700fb51094f72b513fb7d19a312c457bb1996574e53dedcca76c12b03"
}
```

### Sample 84: `de7f881c925d6b72`

| Field | Value |
|---|---|
| SHA-256 | `de7f881c925d6b72c74032922a39764dfc6e37c1122619519bff27fa32478321` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:45:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af68db307ba1749598e5477dfd0832ba` |
| SHA-1 | `19b9eae0e4ed934f4437e532f0ed56497b2479a6` |
| SHA-256 | `de7f881c925d6b72c74032922a39764dfc6e37c1122619519bff27fa32478321` |
| SHA3-384 | `cbc883790702623b0269a51daa59881d5ed7a15d550eae558a5c9311643e54d8601f64a09a7e5272da4a241038ba46fd` |
| TLSH | `T1B7556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS0:SDjxB4m5n8XlaPWi+d+a4TjxQP4O` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_084_de7f881c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de7f881c925d6b72c74032922a39764dfc6e37c1122619519bff27fa32478321"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:45:05"
  condition:
    hash.sha256(0, filesize) == "de7f881c925d6b72c74032922a39764dfc6e37c1122619519bff27fa32478321"
}
```

### Sample 85: `5b8c95cce4e21bc4`

| Field | Value |
|---|---|
| SHA-256 | `5b8c95cce4e21bc441fd1cd104cb5fd1a47ca4ca24b3e7d46f61ba83ff06c691` |
| Family label | `Mirai` |
| File name | `Yboats.arm64` |
| File type | `elf` |
| First seen | `2026-12-01 12:42:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df35bdb619e46b166e070efc9378390f` |
| SHA-1 | `fc7b8198541d08d4355a58812f9c243b74abb211` |
| SHA-256 | `5b8c95cce4e21bc441fd1cd104cb5fd1a47ca4ca24b3e7d46f61ba83ff06c691` |
| SHA3-384 | `f10f3988c1f5ef674d0a58f41c096987ed44d0234b72053f78ce50d16f653ad4a7906320db9b1cb52c8b97016dc565a4` |
| TLSH | `T197C38E94BE0F1D83C2D3D33AA80BCF52712374F492659136BE01429DD59E9A2A9F1B47` |
| SSDEEP | `3072:MkY+Ss7bU/FAGsVmaPLRBfye6wlj2NKmZXB:Mk24lBfVjyKmZXB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_5b8c95cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b8c95cce4e21bc441fd1cd104cb5fd1a47ca4ca24b3e7d46f61ba83ff06c691"
    family = "Mirai"
    file_name = "Yboats.arm64"
    file_type = "elf"
    first_seen = "2026-12-01 12:42:04"
  condition:
    hash.sha256(0, filesize) == "5b8c95cce4e21bc441fd1cd104cb5fd1a47ca4ca24b3e7d46f61ba83ff06c691"
}
```

### Sample 86: `380a5990ce96e0b1`

| Field | Value |
|---|---|
| SHA-256 | `380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2` |
| Family label | `unknown` |
| File name | `380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2` |
| File type | `apk` |
| First seen | `2026-12-01 12:40:45` |
| Reporter | `scharsey` |
| Tags | `apk, cowrie, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fcb655eda73124eab9156f102477f076` |
| SHA-1 | `333afc1952df4de56b3dbfacf3a4c812bd936cde` |
| SHA-256 | `380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2` |
| SHA3-384 | `f0096ddb1dc7b93c83a8a97e8d42518dd26d934b202f6794181be2276e0ff72e854918dc0b3cf340ea59749237b8a2d1` |
| TLSH | `T11C6423649011222F76412EEAD90C4F530AC93BB4A655BFED3ADE1F99B59DE60FCC3110` |
| SSDEEP | `6144:MZZ9Etmsd7N3oGVzSVg/hDuyIB0qVUDM6Lg3jXFl8eieJWJUeMm:MtEnd6GVzSVg/i0qVUDM6+jN/IUeMm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_380a5990
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2"
    family = "unknown"
    file_name = "380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2"
    file_type = "apk"
    first_seen = "2026-12-01 12:40:45"
  condition:
    hash.sha256(0, filesize) == "380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2"
}
```

### Sample 87: `17d88098cb8fd381`

| Field | Value |
|---|---|
| SHA-256 | `17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b` |
| Family label | `unknown` |
| File name | `17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b` |
| File type | `gz` |
| First seen | `2026-12-01 12:40:32` |
| Reporter | `scharsey` |
| Tags | `cowrie, gz, gzip, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `97f2a01f5feac920ecd54f3e11c276a2` |
| SHA-1 | `a5fe6f68c0222ccb72399e7705729d37c28c3805` |
| SHA-256 | `17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b` |
| SHA3-384 | `6a10ecc17fd32e8ddc62b8af75d31b8436fe53fd0b1291661a94bde688914063ba9aa990e6bc7ea0ae7e5da0ed3c52a4` |
| TLSH | `T1A2E5335302617B1866354DBC2C953B0A1E9F872EE4458337D4A66394BEFB3AB570ECC2` |
| SSDEEP | `49152:cOYpd518RJ8kz4a4brHAlCSOvAMaXI6oU5XzsFnRyOY+j14vbkSfEFiQT0Uka6y/:Ybv8Ekz4aW6rzwI6n5Y+jufMiQT0Uk4/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_17d88098
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b"
    family = "unknown"
    file_name = "17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b"
    file_type = "gz"
    first_seen = "2026-12-01 12:40:32"
  condition:
    hash.sha256(0, filesize) == "17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b"
}
```

### Sample 88: `03d4a05c759efd4d`

| Field | Value |
|---|---|
| SHA-256 | `03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c` |
| Family label | `unknown` |
| File name | `03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c` |
| File type | `sh` |
| First seen | `2026-12-01 12:40:12` |
| Reporter | `scharsey` |
| Tags | `bourne-again, cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dfa1f89888f96fec384fc93538771a1b` |
| SHA-1 | `9763d3a0e17295f8e88c368ee16c5fd1dd8a3f2b` |
| SHA-256 | `03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c` |
| SHA3-384 | `a56715267822c4c8b716d942d2e48e5f30a74d9b0a4954d03d7da7aa63e4c7fe1b8495b0d3b5850e338872e43ecfde37` |
| TLSH | `T1B6326211B96867F1613C80E1791F2184F718A5BFCE993DB9B4AF74783224ACC54FA263` |
| SSDEEP | `192:miFa1ZIJvH8czELQ+IXo85Ca3knBdpdlfb0iA98sdrUtvwZMIKopVVFoGpKueJA2:miEHe8LFIXo85ChBD0irsdrUtIZMIXpq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_03d4a05c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c"
    family = "unknown"
    file_name = "03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c"
    file_type = "sh"
    first_seen = "2026-12-01 12:40:12"
  condition:
    hash.sha256(0, filesize) == "03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c"
}
```

### Sample 89: `8f28ef2d7d161fc6`

| Field | Value |
|---|---|
| SHA-256 | `8f28ef2d7d161fc6a2f267fb7caa3fd6235a95dfc16d58518533fbb5e2ff86fc` |
| Family label | `Mirai` |
| File name | `arm` |
| File type | `elf` |
| First seen | `2026-12-01 12:37:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8bfd375ea893e3ec04978a17c1dea2d1` |
| SHA-1 | `882f6bad5c64d40e918906628181c0e8a3f70903` |
| SHA-256 | `8f28ef2d7d161fc6a2f267fb7caa3fd6235a95dfc16d58518533fbb5e2ff86fc` |
| SHA3-384 | `963967830323962ac2b8fff508a677df570255f97d7a999e07fdda24f326d116fb7ccc8ef9fd713f3d61febb483ddd24` |
| TLSH | `T15E930941BD429F13C5C322F6F7AE068C3B166BE9D2DB3103E9216FA037864DB1D26A51` |
| TELFHASH | `t1b851dddb9b340fdc6bd1830481de151e8bfd31ee5704a955df8d278f8682aa1b41e432` |
| SSDEEP | `1536:MJuKKyKYppVIm9r1UiWBSSoxWlaWehRX8oP8xQY9ZHD77wQzf8j38hOqDvJjoha:MgKJr9FKqWMPxP8xQY9hwb3OJsha` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_8f28ef2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f28ef2d7d161fc6a2f267fb7caa3fd6235a95dfc16d58518533fbb5e2ff86fc"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-01 12:37:04"
  condition:
    hash.sha256(0, filesize) == "8f28ef2d7d161fc6a2f267fb7caa3fd6235a95dfc16d58518533fbb5e2ff86fc"
}
```

### Sample 90: `d5928a01f07cf169`

| Field | Value |
|---|---|
| SHA-256 | `d5928a01f07cf1695659a090aca33c59cf0330c5e5656caede615b43755faf0c` |
| Family label | `Mirai` |
| File name | `Yboats.mpsl` |
| File type | `elf` |
| First seen | `2026-12-01 12:34:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `199ea732da9a14254e011198f78f7ffd` |
| SHA-1 | `f88eab2bbd20485562de2fccd3f52651a9e7197f` |
| SHA-256 | `d5928a01f07cf1695659a090aca33c59cf0330c5e5656caede615b43755faf0c` |
| SHA3-384 | `2aec07bb399a7547886c9f4757c432fdf42bf24d15fd0e5bb6dce23e2191fe3abb3418fd97015ab4a0bf4adcc721ff83` |
| TLSH | `T11604094AAE605EEBC05FCE700579830715DD58EBB2F5733A7278CE9C35AE20546E3898` |
| SSDEEP | `1536:31g67UxTdj5SikCp/8R4qxYYmtnbv5pKpcdpLQ+688NBMJJ5nyOv95K4V3K9IFr6:3TQxTdVpt24qxinbgc3/gMv592AF1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_d5928a01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5928a01f07cf1695659a090aca33c59cf0330c5e5656caede615b43755faf0c"
    family = "Mirai"
    file_name = "Yboats.mpsl"
    file_type = "elf"
    first_seen = "2026-12-01 12:34:09"
  condition:
    hash.sha256(0, filesize) == "d5928a01f07cf1695659a090aca33c59cf0330c5e5656caede615b43755faf0c"
}
```

### Sample 91: `130ee29861395ceb`

| Field | Value |
|---|---|
| SHA-256 | `130ee29861395ceb823a41673eece8b261febeb60d7325c080cdf57a402592de` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:34:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9992004247d5565288e875fc8d4f51bf` |
| SHA-1 | `c4af262c7433885e33ae28b0f94f43e3a76943e1` |
| SHA-256 | `130ee29861395ceb823a41673eece8b261febeb60d7325c080cdf57a402592de` |
| SHA3-384 | `41b3a787f1e92bad7e027d207a98a741fffba59031168fca16b28680303a2f2b36e623dcf5885fb818b01501d7094ca4` |
| TLSH | `T19E556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSO:SDjxB4m5n8XlaPWi+d+a4TjxQP4A` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_091_130ee298
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "130ee29861395ceb823a41673eece8b261febeb60d7325c080cdf57a402592de"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:34:06"
  condition:
    hash.sha256(0, filesize) == "130ee29861395ceb823a41673eece8b261febeb60d7325c080cdf57a402592de"
}
```

### Sample 92: `85148c80160611eb`

| Field | Value |
|---|---|
| SHA-256 | `85148c80160611ebbda276677714430c74e044e3d743a77b6922f1ca15d9b137` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:34:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68e7b448b3f44e01d1df9cacb61af083` |
| SHA-1 | `1a4552f7895214d3d84b34ed2a935a827ee38752` |
| SHA-256 | `85148c80160611ebbda276677714430c74e044e3d743a77b6922f1ca15d9b137` |
| SHA3-384 | `ed855f52b98088ca929b74ef1ea462eeead89aa7c43c7a577596c6f8e98c354a95596a157b3ec70f2d276151083a9a63` |
| TLSH | `T12F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS3:SDjxB4m5n8XlaPWi+d+a4TjxQP4V` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_092_85148c80
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85148c80160611ebbda276677714430c74e044e3d743a77b6922f1ca15d9b137"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:34:04"
  condition:
    hash.sha256(0, filesize) == "85148c80160611ebbda276677714430c74e044e3d743a77b6922f1ca15d9b137"
}
```

### Sample 93: `8ce4fd3f702a0ddd`

| Field | Value |
|---|---|
| SHA-256 | `8ce4fd3f702a0ddded52f41a30a5fc0ab6fbd125a547e39d060df9a6f2e79358` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:29:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89b985d409c77718be64e328f13b4567` |
| SHA-1 | `2ef400154735a2a78cfde77d100829c0c7e49c95` |
| SHA-256 | `8ce4fd3f702a0ddded52f41a30a5fc0ab6fbd125a547e39d060df9a6f2e79358` |
| SHA3-384 | `47b50d7ed63f6a3d2c2f0f45eced4dc5ced4f21a553c0807cf74196382f558721a3404544847c0d112cd9da45d6d3e1a` |
| TLSH | `T1D0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSN:SDjxB4m5n8XlaPWi+d+a4TjxQP4z` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_093_8ce4fd3f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ce4fd3f702a0ddded52f41a30a5fc0ab6fbd125a547e39d060df9a6f2e79358"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:29:03"
  condition:
    hash.sha256(0, filesize) == "8ce4fd3f702a0ddded52f41a30a5fc0ab6fbd125a547e39d060df9a6f2e79358"
}
```

### Sample 94: `ce03e3f521e4fb79`

| Field | Value |
|---|---|
| SHA-256 | `ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd` |
| Family label | `Olympic` |
| File name | `ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd.exe` |
| File type | `exe` |
| First seen | `2026-12-01 12:28:32` |
| Reporter | `anonymous` |
| Tags | `exe, Olympic` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95108715d59b3904bcbfc339ebdbf002` |
| SHA-1 | `4571588ab9f4dd42a622a05bdee68a320b910671` |
| SHA-256 | `ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd` |
| SHA3-384 | `cc9b0049e42e9e6b8211db76d25f1bb9cd1cb4a3dce4c6fa839e9f43bf128f8e3699a51465abe29a7e7f22f765e0d902` |
| IMPHASH | `1637b8e12bf18a63470a7889fb2c8f9b` |
| TLSH | `T17C868D19B67900E9E89AC078C287912397717CCB1774AEDF46909AB72F676F01F3A740` |
| SSDEEP | `98304:4ajdTYoK27x4EavWNHJWekR88Lsiv+pLW:H+oKGx41WNHJ9kC85iLW` |

#### Technical Assessment

- The sample is tracked as `Olympic` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Olympic_094_ce03e3f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd"
    family = "Olympic"
    file_name = "ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd.exe"
    file_type = "exe"
    first_seen = "2026-12-01 12:28:32"
  condition:
    hash.sha256(0, filesize) == "ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd"
}
```

### Sample 95: `907df967f9e7d5c4`

| Field | Value |
|---|---|
| SHA-256 | `907df967f9e7d5c42653cfc7fc9b2fb14b4e1e10ef79e9775d1bbac2fd69dbe5` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:24:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61eb3c91126281dce148e556ae7df132` |
| SHA-1 | `c26a139bc245e1379dadb6e04a7668882aa3d257` |
| SHA-256 | `907df967f9e7d5c42653cfc7fc9b2fb14b4e1e10ef79e9775d1bbac2fd69dbe5` |
| SHA3-384 | `9bd085d198ee4dd0cce849dfb712c9e96b8143fbcc30126a48288ab8fbc9e25bc960f6266f6c2bb69d570ab3054ee7a2` |
| TLSH | `T14D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS7:SDjxB4m5n8XlaPWi+d+a4TjxQP4l` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_095_907df967
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "907df967f9e7d5c42653cfc7fc9b2fb14b4e1e10ef79e9775d1bbac2fd69dbe5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:24:04"
  condition:
    hash.sha256(0, filesize) == "907df967f9e7d5c42653cfc7fc9b2fb14b4e1e10ef79e9775d1bbac2fd69dbe5"
}
```

### Sample 96: `e9647892ba585589`

| Field | Value |
|---|---|
| SHA-256 | `e9647892ba5855895f6d9ad5423d888702f8e899e91c17f9f0c2f704e30040bd` |
| Family label | `unknown` |
| File name | `pwnbeacon_amd64` |
| File type | `elf` |
| First seen | `2026-12-01 12:23:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b8053f1cefa7341936c40b9dabdbfed` |
| SHA-1 | `ca21353605dbba0aa94a34a76a3db5a501ad1c7f` |
| SHA-256 | `e9647892ba5855895f6d9ad5423d888702f8e899e91c17f9f0c2f704e30040bd` |
| SHA3-384 | `bfb53c652ad89929d7cc9868e8d89af30129144411b451208d044863898bfdfcdb32798bd631edcb74098ce631438454` |
| TLSH | `T10C664A53EC9519E9C0EED5308A669662BF717C494B2163E31B60F2383F77BD0A9B9304` |
| TELFHASH | `t19b32647149bc35b5b696da10b3a3b1f496371ca522f838f51463e895ffc1e801ca683b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:YrTBwl35gAmX7WL6lMdBtIs0nQ8eGttQG8c+QyAHtghRT3EGKWK5K2KZ3xGi96Us:aC0A8dlOovtt66tghiQGzLE8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_e9647892
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9647892ba5855895f6d9ad5423d888702f8e899e91c17f9f0c2f704e30040bd"
    family = "unknown"
    file_name = "pwnbeacon_amd64"
    file_type = "elf"
    first_seen = "2026-12-01 12:23:05"
  condition:
    hash.sha256(0, filesize) == "e9647892ba5855895f6d9ad5423d888702f8e899e91c17f9f0c2f704e30040bd"
}
```

### Sample 97: `d8c8f320d65c326b`

| Field | Value |
|---|---|
| SHA-256 | `d8c8f320d65c326bc262bacd6c73b838ce4b24966bec7174dfc2475e9af387f8` |
| Family label | `Mirai` |
| File name | `Yboats.mips` |
| File type | `elf` |
| First seen | `2026-12-01 12:18:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ca507da0e4843ed145996db846337234` |
| SHA-1 | `0ddc5d6caaa05299a57efa39004fc925530cd9ce` |
| SHA-256 | `d8c8f320d65c326bc262bacd6c73b838ce4b24966bec7174dfc2475e9af387f8` |
| SHA3-384 | `6df75c498329c1837da05c6290aa1d081bd4948f2e652ad67887aba16ee0b3c08c9b0db42e007778919392097006c259` |
| TLSH | `T180040A5A7B11CFA2C369C6700AF3C65666F9265217D28485F22CCE282F6134D782FFD5` |
| TELFHASH | `t172e0ec3c643c03b0d2c9dc6e85ddfb14d820d1eaa5311c27c994c9b89a75e469c01c68` |
| SSDEEP | `3072:g64ZBE+gqY4umSV0WQ6VseGjbrdGeMRPd3yzJf3jWBm:gU+gqY6SA6Vt8nsY17h` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_d8c8f320
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8c8f320d65c326bc262bacd6c73b838ce4b24966bec7174dfc2475e9af387f8"
    family = "Mirai"
    file_name = "Yboats.mips"
    file_type = "elf"
    first_seen = "2026-12-01 12:18:08"
  condition:
    hash.sha256(0, filesize) == "d8c8f320d65c326bc262bacd6c73b838ce4b24966bec7174dfc2475e9af387f8"
}
```

### Sample 98: `e60f898eac1a1a7f`

| Field | Value |
|---|---|
| SHA-256 | `e60f898eac1a1a7f0eb187ffc777c582c2d000436f36bcc9ae753865769e46e6` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:18:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f8847f60b29da73e088f8ef41d7cf463` |
| SHA-1 | `7d0356a1d63898225519591eb0cb13d2e630eea8` |
| SHA-256 | `e60f898eac1a1a7f0eb187ffc777c582c2d000436f36bcc9ae753865769e46e6` |
| SHA3-384 | `8674bce0fc38de9329e58840de7e56751909ad79c898a688b05e20fd313c0e49c4aa4d24794aed9780a057906d286ce3` |
| TLSH | `T1E2556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSu:SDjxB4m5n8XlaPWi+d+a4TjxQP4o` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_098_e60f898e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e60f898eac1a1a7f0eb187ffc777c582c2d000436f36bcc9ae753865769e46e6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:18:05"
  condition:
    hash.sha256(0, filesize) == "e60f898eac1a1a7f0eb187ffc777c582c2d000436f36bcc9ae753865769e46e6"
}
```

### Sample 99: `19e4e7c9c1e5cc1e`

| Field | Value |
|---|---|
| SHA-256 | `19e4e7c9c1e5cc1e34b3755e3c6a5a1ccb3bbb6e387b88654f5bc1b869f97884` |
| Family label | `Mirai` |
| File name | `Yboats.x64` |
| File type | `elf` |
| First seen | `2026-12-01 12:17:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3113e7e3a0dd588c6148f3fdea72f206` |
| SHA-1 | `db11f4dc2225cdd7d3615f90712ff23581fc7b0b` |
| SHA-256 | `19e4e7c9c1e5cc1e34b3755e3c6a5a1ccb3bbb6e387b88654f5bc1b869f97884` |
| SHA3-384 | `07362824666c880b2dfd49d704b20aa8ae1b7cc818532e9e19731c31d3536d0f054338cc85e68927a81f456a355bafed` |
| TLSH | `T1E0B33A06B44688FDC447C1708B6FD823ED65BCD9123179AB7785BF702D3AA221E6AB11` |
| TELFHASH | `t1b041d3f12e853894b1f7fa767303cbb6ac37166452d131e8e47378e25e257811e72461` |
| SSDEEP | `1536:vdhSdHU3/FyL9dgEiD7ouBxBO3YnQK+yEXO0T6bI31+CxQATbAcF4p3or/yUc:VhDGhcTKROx0+M1X/y` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_19e4e7c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19e4e7c9c1e5cc1e34b3755e3c6a5a1ccb3bbb6e387b88654f5bc1b869f97884"
    family = "Mirai"
    file_name = "Yboats.x64"
    file_type = "elf"
    first_seen = "2026-12-01 12:17:07"
  condition:
    hash.sha256(0, filesize) == "19e4e7c9c1e5cc1e34b3755e3c6a5a1ccb3bbb6e387b88654f5bc1b869f97884"
}
```

### Sample 100: `ef725a607649844a`

| Field | Value |
|---|---|
| SHA-256 | `ef725a607649844a3a6519e43d8cd4eb8b309b65e14fbac6b5e8bc20fef0b0d3` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-01 12:17:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `85bd56292243c4a7166f35f0272e8c01` |
| SHA-1 | `7c164291bd3ddcf149ed2db4379c97d5498c8ae7` |
| SHA-256 | `ef725a607649844a3a6519e43d8cd4eb8b309b65e14fbac6b5e8bc20fef0b0d3` |
| SHA3-384 | `f4d814c1b950fcf273a95cbdc02621982fb06263012ca25a774f40ee0a641de8157cfed39944b896800adca4ac632461` |
| TLSH | `T134556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSl:SDjxB4m5n8XlaPWi+d+a4TjxQP4n` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_100_ef725a60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef725a607649844a3a6519e43d8cd4eb8b309b65e14fbac6b5e8bc20fef0b0d3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:17:05"
  condition:
    hash.sha256(0, filesize) == "ef725a607649844a3a6519e43d8cd4eb8b309b65e14fbac6b5e8bc20fef0b0d3"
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
 * Generated: 2026-12-01T16:15:20.091348+00:00
 */

rule MalwareBazaar_unknown_001_9a6fb96d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a"
    family = "unknown"
    file_name = "mariogta.exe"
    file_type = "exe"
    first_seen = "2026-12-01 16:13:22"
  condition:
    hash.sha256(0, filesize) == "9a6fb96d4d524f8ea2fe4c565fde72e726a220ddadac987c75aeef75c6ac599a"
}

rule MalwareBazaar_unknown_002_ff68e58f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff68e58fbe2855757f183015935b4819ba16326daf1b472e1f1ce414cd204ab7"
    family = "unknown"
    file_name = "getter.php"
    file_type = "exe"
    first_seen = "2026-12-01 16:13:16"
  condition:
    hash.sha256(0, filesize) == "ff68e58fbe2855757f183015935b4819ba16326daf1b472e1f1ce414cd204ab7"
}

rule MalwareBazaar_unknown_003_170de67a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "170de67a898466623e9c25ba7480915a2a64a15b7ffa5775b74a7c49356be364"
    family = "unknown"
    file_name = "cv.sh"
    file_type = "sh"
    first_seen = "2026-12-01 15:55:20"
  condition:
    hash.sha256(0, filesize) == "170de67a898466623e9c25ba7480915a2a64a15b7ffa5775b74a7c49356be364"
}

rule MalwareBazaar_unknown_004_55ad55c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "55ad55c5a36a2bded00ee4050e8a7f8b1a662923713baf532d41c486ad13da23"
    family = "unknown"
    file_name = "v.sh"
    file_type = "sh"
    first_seen = "2026-12-01 15:55:17"
  condition:
    hash.sha256(0, filesize) == "55ad55c5a36a2bded00ee4050e8a7f8b1a662923713baf532d41c486ad13da23"
}

rule MalwareBazaar_Mirai_005_dabc6f98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dabc6f9896dac8a7f33c4908bfe362cb22b088e059b3e84e0fd1939f69f4af6e"
    family = "Mirai"
    file_name = "uw_bot_mipsel"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:15"
  condition:
    hash.sha256(0, filesize) == "dabc6f9896dac8a7f33c4908bfe362cb22b088e059b3e84e0fd1939f69f4af6e"
}

rule MalwareBazaar_unknown_006_95561256
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95561256b568256ffc18ad94fbb624c78d5ec66d7967f8b82b71ee6820a7ed70"
    family = "unknown"
    file_name = ".ke876d3_bot_ppc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:12"
  condition:
    hash.sha256(0, filesize) == "95561256b568256ffc18ad94fbb624c78d5ec66d7967f8b82b71ee6820a7ed70"
}

rule MalwareBazaar_unknown_007_ca0945cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca0945cbeed75125847a391d518b676ece4033c3095911233ced3cacd434de84"
    family = "unknown"
    file_name = "bot_arm64"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:09"
  condition:
    hash.sha256(0, filesize) == "ca0945cbeed75125847a391d518b676ece4033c3095911233ced3cacd434de84"
}

rule MalwareBazaar_unknown_008_6561baab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6561baab9b0260cbfc315236702c5c6a5897f34baaf0d10d512f2c8f77fcf1b1"
    family = "unknown"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:06"
  condition:
    hash.sha256(0, filesize) == "6561baab9b0260cbfc315236702c5c6a5897f34baaf0d10d512f2c8f77fcf1b1"
}

rule MalwareBazaar_unknown_009_d3020c79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3020c7914dc62ea3b9958700937cdbd0d818e0922020ad232e9348ad0d378dc"
    family = "unknown"
    file_name = "bot_ppc64le"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:03"
  condition:
    hash.sha256(0, filesize) == "d3020c7914dc62ea3b9958700937cdbd0d818e0922020ad232e9348ad0d378dc"
}

rule MalwareBazaar_Mirai_010_e83c7f6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e83c7f6ffbdb131600dae28a199f142bc52d3f28540d04c7c696de8c935da2ca"
    family = "Mirai"
    file_name = "uw_bot_x86"
    file_type = "elf"
    first_seen = "2026-12-01 15:55:00"
  condition:
    hash.sha256(0, filesize) == "e83c7f6ffbdb131600dae28a199f142bc52d3f28540d04c7c696de8c935da2ca"
}

rule MalwareBazaar_unknown_011_4ae87eb7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ae87eb7e82191d44e16087799ff3964277fd39fee592d40b120fc45ecdb7241"
    family = "unknown"
    file_name = ".ke876d3_bot_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:57"
  condition:
    hash.sha256(0, filesize) == "4ae87eb7e82191d44e16087799ff3964277fd39fee592d40b120fc45ecdb7241"
}

rule MalwareBazaar_unknown_012_fa4f4f3f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa4f4f3f6e92a599e415db0ee981994903affa9320bbc849d072603cc83ad5e1"
    family = "unknown"
    file_name = "bot_amd64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:54"
  condition:
    hash.sha256(0, filesize) == "fa4f4f3f6e92a599e415db0ee981994903affa9320bbc849d072603cc83ad5e1"
}

rule MalwareBazaar_unknown_013_4ca23c62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ca23c629ad3bc7adc85118b7350167cd0860911f1f0f09ccd4da685aa7de95e"
    family = "unknown"
    file_name = "bot_mipsle"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:51"
  condition:
    hash.sha256(0, filesize) == "4ca23c629ad3bc7adc85118b7350167cd0860911f1f0f09ccd4da685aa7de95e"
}

rule MalwareBazaar_unknown_014_93ad1015
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93ad1015a8d0ff6d66e071b47a21b094fe63d63d1d00f01fb2d8537e6a96dbd8"
    family = "unknown"
    file_name = "bot_arm7"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:49"
  condition:
    hash.sha256(0, filesize) == "93ad1015a8d0ff6d66e071b47a21b094fe63d63d1d00f01fb2d8537e6a96dbd8"
}

rule MalwareBazaar_Mirai_015_4e8b579b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e8b579b22f5f4dc16b5a6e5d4df8515159596761e5f3df20af53b5d5e1db5ea"
    family = "Mirai"
    file_name = "uw_bot_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:46"
  condition:
    hash.sha256(0, filesize) == "4e8b579b22f5f4dc16b5a6e5d4df8515159596761e5f3df20af53b5d5e1db5ea"
}

rule MalwareBazaar_Gafgyt_016_2f5e028b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f5e028b84da34f0bf69e468b83e0e2c39fb92b67c3877710b857049412085ad"
    family = "Gafgyt"
    file_name = "tinybeacon_mipsle"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:43"
  condition:
    hash.sha256(0, filesize) == "2f5e028b84da34f0bf69e468b83e0e2c39fb92b67c3877710b857049412085ad"
}

rule MalwareBazaar_unknown_017_6c301cc8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c301cc805acb824984f27be2315bb886207bbd0ac6fad304991094fb900eb20"
    family = "unknown"
    file_name = "bot_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:40"
  condition:
    hash.sha256(0, filesize) == "6c301cc805acb824984f27be2315bb886207bbd0ac6fad304991094fb900eb20"
}

rule MalwareBazaar_unknown_018_a43dfdb0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a43dfdb0717ffb40418caacf65ea63fffdad257358dea3bf021916a02262921a"
    family = "unknown"
    file_name = ".ke876d3_bot_arm7"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:38"
  condition:
    hash.sha256(0, filesize) == "a43dfdb0717ffb40418caacf65ea63fffdad257358dea3bf021916a02262921a"
}

rule MalwareBazaar_unknown_019_db301dc2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db301dc28ab2940cf2d372636b76924676fd55fa45df09cdd9748dd7110a455f"
    family = "unknown"
    file_name = "bot_386"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:35"
  condition:
    hash.sha256(0, filesize) == "db301dc28ab2940cf2d372636b76924676fd55fa45df09cdd9748dd7110a455f"
}

rule MalwareBazaar_unknown_020_6f93672e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f93672e1658c8f2d201c284adba8c0d72ca68b020fd7b4b71290340d2bbee95"
    family = "unknown"
    file_name = "bot_ppc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:32"
  condition:
    hash.sha256(0, filesize) == "6f93672e1658c8f2d201c284adba8c0d72ca68b020fd7b4b71290340d2bbee95"
}

rule MalwareBazaar_Mirai_021_de407d92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de407d92d428e0d298ede028d2db6fbfc8e2e6af9b3b2f9692beab1649486a21"
    family = "Mirai"
    file_name = "uw_bot_x86_64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:29"
  condition:
    hash.sha256(0, filesize) == "de407d92d428e0d298ede028d2db6fbfc8e2e6af9b3b2f9692beab1649486a21"
}

rule MalwareBazaar_unknown_022_ec620947
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec62094790342fd23ba79b7b0514c6e73874e19c1e747b2732e2a5dcf3fcf0cd"
    family = "unknown"
    file_name = "orig_bot_mipsle"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:26"
  condition:
    hash.sha256(0, filesize) == "ec62094790342fd23ba79b7b0514c6e73874e19c1e747b2732e2a5dcf3fcf0cd"
}

rule MalwareBazaar_unknown_023_fe00528b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe00528be10bfda4ad8c0d77adc9eea8508fccf6849ccb64d43aef82932211ad"
    family = "unknown"
    file_name = ".k862de3_bot_amd64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:24"
  condition:
    hash.sha256(0, filesize) == "fe00528be10bfda4ad8c0d77adc9eea8508fccf6849ccb64d43aef82932211ad"
}

rule MalwareBazaar_unknown_024_37519d83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37519d83ca1ea26a463ad00cb4e218603a4bf69b40d890f80cd37b04c3a989ef"
    family = "unknown"
    file_name = "orig_bot_ppc64le"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:21"
  condition:
    hash.sha256(0, filesize) == "37519d83ca1ea26a463ad00cb4e218603a4bf69b40d890f80cd37b04c3a989ef"
}

rule MalwareBazaar_Mirai_025_24b87847
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24b87847176cbada5e3b2f07435be8fcfd18c62536e625789ae6cb9eef21f0af"
    family = "Mirai"
    file_name = "uw_bot_armhf"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:18"
  condition:
    hash.sha256(0, filesize) == "24b87847176cbada5e3b2f07435be8fcfd18c62536e625789ae6cb9eef21f0af"
}

rule MalwareBazaar_unknown_026_811f181b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "811f181bd264c58758ddd777dee6c4534f9ddd926d58c280bc22971e5f94cb3a"
    family = "unknown"
    file_name = ".ke876d3_bot_386"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:15"
  condition:
    hash.sha256(0, filesize) == "811f181bd264c58758ddd777dee6c4534f9ddd926d58c280bc22971e5f94cb3a"
}

rule MalwareBazaar_unknown_027_6178aa74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6178aa74723ba179d8296806d31d5f6b253f4c7e6b5d254b424289f4ecf77222"
    family = "unknown"
    file_name = "orig_bot_arm64"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:12"
  condition:
    hash.sha256(0, filesize) == "6178aa74723ba179d8296806d31d5f6b253f4c7e6b5d254b424289f4ecf77222"
}

rule MalwareBazaar_Mirai_028_75cdfdfa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75cdfdfa3c4a602503a83b6acb5c530b56145f864fae79baad4ede06284dbf5f"
    family = "Mirai"
    file_name = "tinybeacon_arm"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:09"
  condition:
    hash.sha256(0, filesize) == "75cdfdfa3c4a602503a83b6acb5c530b56145f864fae79baad4ede06284dbf5f"
}

rule MalwareBazaar_Mirai_029_5dc1bd2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5dc1bd2c1046e526966fe021c2c8f26691e6b2bde7c08a2db7fd48c3dacb213a"
    family = "Mirai"
    file_name = "uw_bot_mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:07"
  condition:
    hash.sha256(0, filesize) == "5dc1bd2c1046e526966fe021c2c8f26691e6b2bde7c08a2db7fd48c3dacb213a"
}

rule MalwareBazaar_Gafgyt_030_a74e6e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a74e6e16f0a4edbf9c5e509cde457353cc57193bf456d7b15de286865990909d"
    family = "Gafgyt"
    file_name = "tinybeacon_mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:54:04"
  condition:
    hash.sha256(0, filesize) == "a74e6e16f0a4edbf9c5e509cde457353cc57193bf456d7b15de286865990909d"
}

rule MalwareBazaar_njrat_031_8c7f2344
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69"
    family = "njrat"
    file_name = "0098ae1771b9283883bf77b977d1db6b.exe"
    file_type = "exe"
    first_seen = "2026-12-01 15:50:07"
  condition:
    hash.sha256(0, filesize) == "8c7f234429d2abf24af3dc8f3eba810ac07596d04f93e040e6c4a7c031a76f69"
}

rule MalwareBazaar_unknown_032_4457ea54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6"
    family = "unknown"
    file_name = "4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6.bin"
    file_type = "zip"
    first_seen = "2026-12-01 15:31:13"
  condition:
    hash.sha256(0, filesize) == "4457ea54f9031985555878fb9486aca366aa781aa03b89f959057ce3f6e551a6"
}

rule MalwareBazaar_unknown_033_b24cdef7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b"
    family = "unknown"
    file_name = "b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b.bin"
    file_type = "zip"
    first_seen = "2026-12-01 15:30:37"
  condition:
    hash.sha256(0, filesize) == "b24cdef72f4bd494a55bca783724d6e501c076d5dc1d217785a317d5e0599f7b"
}

rule MalwareBazaar_unknown_034_2df59c39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17"
    family = "unknown"
    file_name = "2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17.bin"
    file_type = "zip"
    first_seen = "2026-12-01 15:30:17"
  condition:
    hash.sha256(0, filesize) == "2df59c39c3d2d88f3b5469b13d8fb108c1b54696dae4d7c06fdea4b17e181c17"
}

rule MalwareBazaar_Mirai_035_c1d8171c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1d8171c7ba04c559744b736e847e5bdde7803dd8f10ce026023c23bdd84de28"
    family = "Mirai"
    file_name = "jett.s390x"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:50"
  condition:
    hash.sha256(0, filesize) == "c1d8171c7ba04c559744b736e847e5bdde7803dd8f10ce026023c23bdd84de28"
}

rule MalwareBazaar_Mirai_036_2bff3f51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bff3f5194d5500f0442d9998cb2c12f46e9f8b04e4e438d8b8c25f5ce4babf7"
    family = "Mirai"
    file_name = "jett.x86_64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:47"
  condition:
    hash.sha256(0, filesize) == "2bff3f5194d5500f0442d9998cb2c12f46e9f8b04e4e438d8b8c25f5ce4babf7"
}

rule MalwareBazaar_Mirai_037_ac78ea6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac78ea6e77791782113f4b7c6dad5b5bdb11b86d5af7bbdcb6156feb30177457"
    family = "Mirai"
    file_name = "jett.ppc64le"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:44"
  condition:
    hash.sha256(0, filesize) == "ac78ea6e77791782113f4b7c6dad5b5bdb11b86d5af7bbdcb6156feb30177457"
}

rule MalwareBazaar_Mirai_038_ad673f8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad673f8f3303d3843e43b4e20f48fa24a3eab5e9022dda35a21fa9a13a64205f"
    family = "Mirai"
    file_name = "jett.ppc"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:42"
  condition:
    hash.sha256(0, filesize) == "ad673f8f3303d3843e43b4e20f48fa24a3eab5e9022dda35a21fa9a13a64205f"
}

rule MalwareBazaar_Mirai_039_2d112280
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d1122806eaa86f92a476c4dea04c5d8004ba68f0eba69ddd8a604f48c6b53a6"
    family = "Mirai"
    file_name = "jett.mips"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:39"
  condition:
    hash.sha256(0, filesize) == "2d1122806eaa86f92a476c4dea04c5d8004ba68f0eba69ddd8a604f48c6b53a6"
}

rule MalwareBazaar_Mirai_040_8de828f8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8de828f8b04e5d931ce70eb7eccce2a84190af1e53a30379b645a04de84bf9d2"
    family = "Mirai"
    file_name = "jett.ppc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:36"
  condition:
    hash.sha256(0, filesize) == "8de828f8b04e5d931ce70eb7eccce2a84190af1e53a30379b645a04de84bf9d2"
}

rule MalwareBazaar_Mirai_041_7b43bc72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b43bc72ff59ea6414a3adb78d3a253881fc8d849e71c7c3f5ba7ee8b3f18124"
    family = "Mirai"
    file_name = "jett.mips64el"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:33"
  condition:
    hash.sha256(0, filesize) == "7b43bc72ff59ea6414a3adb78d3a253881fc8d849e71c7c3f5ba7ee8b3f18124"
}

rule MalwareBazaar_Mirai_042_a1ecfe05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1ecfe05be3be927bc2ee5ebb52a1a31554fa45ddaf9868a8a60e5844aa25184"
    family = "Mirai"
    file_name = "jett.armv5l"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:30"
  condition:
    hash.sha256(0, filesize) == "a1ecfe05be3be927bc2ee5ebb52a1a31554fa45ddaf9868a8a60e5844aa25184"
}

rule MalwareBazaar_Mirai_043_c215af91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c215af91867dc68c25df022c3653c6146963f5bc5fda3a81e1c819a33262f8a7"
    family = "Mirai"
    file_name = "jett.sh4"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:27"
  condition:
    hash.sha256(0, filesize) == "c215af91867dc68c25df022c3653c6146963f5bc5fda3a81e1c819a33262f8a7"
}

rule MalwareBazaar_WannaCry_044_ad0fbde9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8"
    family = "WannaCry"
    file_name = "ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8"
    file_type = "exe"
    first_seen = "2026-12-01 15:15:24"
  condition:
    hash.sha256(0, filesize) == "ad0fbde98e900b0a147ad99483d471800a0f8afa5da02b6fb757e1ba963f94f8"
}

rule MalwareBazaar_Mirai_045_dec02d86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dec02d86bee59b753c7960483ab7ff3cf2032949a52ab7b1d8a23d1f70454604"
    family = "Mirai"
    file_name = "jett.mips64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:24"
  condition:
    hash.sha256(0, filesize) == "dec02d86bee59b753c7960483ab7ff3cf2032949a52ab7b1d8a23d1f70454604"
}

rule MalwareBazaar_Mirai_046_42ca430d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42ca430dfbc160c889205649b4f50d9ca6cd3a4e26b19397d16ecdea19f40162"
    family = "Mirai"
    file_name = "jett.sparc64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:21"
  condition:
    hash.sha256(0, filesize) == "42ca430dfbc160c889205649b4f50d9ca6cd3a4e26b19397d16ecdea19f40162"
}

rule MalwareBazaar_Mirai_047_cb447839
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb44783981850a4f424fbc3e4d68923ae8341d550368dca230d5afb3d15f3b7b"
    family = "Mirai"
    file_name = "jett.riscv64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:18"
  condition:
    hash.sha256(0, filesize) == "cb44783981850a4f424fbc3e4d68923ae8341d550368dca230d5afb3d15f3b7b"
}

rule MalwareBazaar_Mirai_048_9adc2049
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9adc204960858027b1b9bcc2d04501d3e534eef9bef87194db7eaadb0720b6a1"
    family = "Mirai"
    file_name = "jett.mipsel"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:15"
  condition:
    hash.sha256(0, filesize) == "9adc204960858027b1b9bcc2d04501d3e534eef9bef87194db7eaadb0720b6a1"
}

rule MalwareBazaar_Mirai_049_7ec104bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ec104bf5c0481dabd7ece80edb1090362a55005cd7ffe8a970b6424428c00c7"
    family = "Mirai"
    file_name = "jett.i686"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:12"
  condition:
    hash.sha256(0, filesize) == "7ec104bf5c0481dabd7ece80edb1090362a55005cd7ffe8a970b6424428c00c7"
}

rule MalwareBazaar_Mirai_050_5d1c41b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d1c41b60b55d1691ed25a2b0610a11fa27cf0051a06dfee005f46cca7d32313"
    family = "Mirai"
    file_name = "jett.m68k"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:10"
  condition:
    hash.sha256(0, filesize) == "5d1c41b60b55d1691ed25a2b0610a11fa27cf0051a06dfee005f46cca7d32313"
}

rule MalwareBazaar_Mirai_051_03ada0e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03ada0e0f5fd6fe6bfbdfe1bbb1ddaf93d26bf81f45091a2e0ef5884af751d9f"
    family = "Mirai"
    file_name = "jett.aarch64"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:07"
  condition:
    hash.sha256(0, filesize) == "03ada0e0f5fd6fe6bfbdfe1bbb1ddaf93d26bf81f45091a2e0ef5884af751d9f"
}

rule MalwareBazaar_Mirai_052_d2df3d98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2df3d9840f029ef49e89d64acb6a2652c97de5e17ad1b44047aedfda9d32caa"
    family = "Mirai"
    file_name = "jett.armv7l"
    file_type = "elf"
    first_seen = "2026-12-01 15:15:04"
  condition:
    hash.sha256(0, filesize) == "d2df3d9840f029ef49e89d64acb6a2652c97de5e17ad1b44047aedfda9d32caa"
}

rule MalwareBazaar_RemcosRAT_053_5c06ac30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488"
    family = "RemcosRAT"
    file_name = "USA0810374_-_INV_-_0001049108.pdf.vbs"
    file_type = "vbs"
    first_seen = "2026-12-01 14:44:55"
  condition:
    hash.sha256(0, filesize) == "5c06ac30ea32c656a43161fd225b08fca90401e5d87511823d7952d0e0867488"
}

rule MalwareBazaar_unknown_054_de2460a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53"
    family = "unknown"
    file_name = "de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53"
    file_type = "elf"
    first_seen = "2026-12-01 14:41:09"
  condition:
    hash.sha256(0, filesize) == "de2460a3dd9df90029e2886e3178a18e77d592c141bb888acee8e98ff40dfd53"
}

rule MalwareBazaar_unknown_055_81c1bfcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81c1bfcf7f4360840a342e09a79feaaf2ad0ce0fe7b38062a9fa2f29da6fb519"
    family = "unknown"
    file_name = "e-dekont.pdf.VBE"
    file_type = "vbe"
    first_seen = "2026-12-01 14:39:03"
  condition:
    hash.sha256(0, filesize) == "81c1bfcf7f4360840a342e09a79feaaf2ad0ce0fe7b38062a9fa2f29da6fb519"
}

rule MalwareBazaar_unknown_056_4ba9b3da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032"
    family = "unknown"
    file_name = "4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032.bin"
    file_type = "zip"
    first_seen = "2026-12-01 14:33:15"
  condition:
    hash.sha256(0, filesize) == "4ba9b3da3243a8c90be5590bad426b387d5f31d11eab6963f8f9dda284861032"
}

rule MalwareBazaar_unknown_057_d031b58e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118"
    family = "unknown"
    file_name = "d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118"
    file_type = "elf"
    first_seen = "2026-12-01 14:31:31"
  condition:
    hash.sha256(0, filesize) == "d031b58e1169b2145444c9386d2cdbd90440d1ee155f3bdeb705af0c259f6118"
}

rule MalwareBazaar_unknown_058_2725d7bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2725d7bcac214e8dec0d986bd0893b815dc25d145294b115823b98f012b887db"
    family = "unknown"
    file_name = "FACEITInstaller_64 (5).exe"
    file_type = "exe"
    first_seen = "2026-12-01 14:29:23"
  condition:
    hash.sha256(0, filesize) == "2725d7bcac214e8dec0d986bd0893b815dc25d145294b115823b98f012b887db"
}

rule MalwareBazaar_unknown_059_5b21c5dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b21c5dd775c864b270c19492e791f27d405e57a8078caea5b68ab179acfac1c"
    family = "unknown"
    file_name = "NextGen_mParivahan.apk"
    file_type = "apk"
    first_seen = "2026-12-01 14:19:20"
  condition:
    hash.sha256(0, filesize) == "5b21c5dd775c864b270c19492e791f27d405e57a8078caea5b68ab179acfac1c"
}

rule MalwareBazaar_Hajime_060_465aeb24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "465aeb24d8986164538b79bb239950ab534820f84aa9f4b857c34fe3149414f8"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-01 14:19:04"
  condition:
    hash.sha256(0, filesize) == "465aeb24d8986164538b79bb239950ab534820f84aa9f4b857c34fe3149414f8"
}

rule MalwareBazaar_unknown_061_be7b1db6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be7b1db67609888663167c2801ccab9aefec7f39f0ad902c44ed77170774799a"
    family = "unknown"
    file_name = "FACEITInstaller_64 (4).exe"
    file_type = "exe"
    first_seen = "2026-12-01 14:07:34"
  condition:
    hash.sha256(0, filesize) == "be7b1db67609888663167c2801ccab9aefec7f39f0ad902c44ed77170774799a"
}

rule MalwareBazaar_unknown_062_19bc6a08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19bc6a0872507f5d2350c9f8bc5b5493e1e2cb43d58e4451f2f3e5e1b0ce23ef"
    family = "unknown"
    file_name = "spider.aarch64"
    file_type = "elf"
    first_seen = "2026-12-01 14:02:05"
  condition:
    hash.sha256(0, filesize) == "19bc6a0872507f5d2350c9f8bc5b5493e1e2cb43d58e4451f2f3e5e1b0ce23ef"
}

rule MalwareBazaar_unknown_063_ac446b5d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac446b5d8710de13b7949ecbc7af5097b7a33dd89e83209f640b7c4147918c04"
    family = "unknown"
    file_name = "wrar591.exe"
    file_type = "exe"
    first_seen = "2026-12-01 14:01:18"
  condition:
    hash.sha256(0, filesize) == "ac446b5d8710de13b7949ecbc7af5097b7a33dd89e83209f640b7c4147918c04"
}

rule MalwareBazaar_Formbook_064_9a3dff84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e"
    family = "Formbook"
    file_name = "9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e.exe"
    file_type = "exe"
    first_seen = "2026-12-01 13:58:27"
  condition:
    hash.sha256(0, filesize) == "9a3dff840695b9f85a980926d9fd8071b4d5cffc508a42777719bd65b69b857e"
}

rule MalwareBazaar_Mirai_065_a56323ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a56323ed010230e1b7229a1931d7594a3c3b580c0eb2f9c144b1b16a7bbf612b"
    family = "Mirai"
    file_name = "spider.x86"
    file_type = "elf"
    first_seen = "2026-12-01 13:54:52"
  condition:
    hash.sha256(0, filesize) == "a56323ed010230e1b7229a1931d7594a3c3b580c0eb2f9c144b1b16a7bbf612b"
}

rule MalwareBazaar_Mirai_066_4397974d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4397974da2ae59842617993ac11ae6b1689a1e8cd53d1bfe93384b98035455a9"
    family = "Mirai"
    file_name = "spider.x86_64"
    file_type = "elf"
    first_seen = "2026-12-01 13:51:50"
  condition:
    hash.sha256(0, filesize) == "4397974da2ae59842617993ac11ae6b1689a1e8cd53d1bfe93384b98035455a9"
}

rule MalwareBazaar_LummaStealer_067_692f3176
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "692f31761a7225c806666aaf48508d7172658d123d4ccd042b0bbc07139aa224"
    family = "LummaStealer"
    file_name = "210F41A97D09992227BC531B3BF00056.exe"
    file_type = "exe"
    first_seen = "2026-12-01 13:40:10"
  condition:
    hash.sha256(0, filesize) == "692f31761a7225c806666aaf48508d7172658d123d4ccd042b0bbc07139aa224"
}

rule MalwareBazaar_DairininStealer_068_e3df475b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d"
    family = "DairininStealer"
    file_name = "e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:15"
  condition:
    hash.sha256(0, filesize) == "e3df475b46b4884a91aaa167aa14bc9f8abb77000f316cd6eb151d2a9fa4002d"
}

rule MalwareBazaar_ZukStealer_069_62b97461
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631"
    family = "ZukStealer"
    file_name = "62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:14"
  condition:
    hash.sha256(0, filesize) == "62b9746160f7446d06398ae0735e32552719d751db959c8faefe1f87a554b631"
}

rule MalwareBazaar_QanakiRAT_070_5acb73a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b"
    family = "QanakiRAT"
    file_name = "5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:13"
  condition:
    hash.sha256(0, filesize) == "5acb73a6ba0eddaa69e3b0138ffde6917d830e063f7458d2eb4bb1e7ce0e584b"
}

rule MalwareBazaar_FabricGuardLoader_071_d02f1b96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a"
    family = "FabricGuardLoader"
    file_name = "d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:10"
  condition:
    hash.sha256(0, filesize) == "d02f1b968f20a2a19b76c46bb6b8bd7cfa42ebf7a285d356a71fb8769425993a"
}

rule MalwareBazaar_HellHookBot_072_1a8ea1b9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a"
    family = "HellHookBot"
    file_name = "1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:09"
  condition:
    hash.sha256(0, filesize) == "1a8ea1b940ff4b9f4a7ac1b45e386caecbc8bcc48fd7296fee0b54cc2e62279a"
}

rule MalwareBazaar_unknown_073_a6f93494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9"
    family = "unknown"
    file_name = "a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9"
    file_type = "exe"
    first_seen = "2026-12-01 13:39:09"
  condition:
    hash.sha256(0, filesize) == "a6f93494e777a99f258fa5371d023b266b405f7a58d28407fecf86808de6b4a9"
}

rule MalwareBazaar_unknown_074_754cf655
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74"
    family = "unknown"
    file_name = "754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74.bin"
    file_type = "zip"
    first_seen = "2026-12-01 13:32:28"
  condition:
    hash.sha256(0, filesize) == "754cf65555f85e225ced3c66c33e7d21f8dfdd07912f2e2f3c05476771a9de74"
}

rule MalwareBazaar_unknown_075_7e4f47c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326"
    family = "unknown"
    file_name = "7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326.bin"
    file_type = "js"
    first_seen = "2026-12-01 13:32:09"
  condition:
    hash.sha256(0, filesize) == "7e4f47c8ed43cbc324117988b5038ac13f8faa45233a17fa8e7de37d20a5f326"
}

rule MalwareBazaar_unknown_076_bd1d5471
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b"
    family = "unknown"
    file_name = "bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b.bin"
    file_type = "zip"
    first_seen = "2026-12-01 13:31:52"
  condition:
    hash.sha256(0, filesize) == "bd1d5471c1e14faba98fd47a8b0b80633714aa8c808c30bbcd4e2c632f1baa8b"
}

rule MalwareBazaar_Prometei_077_d5667bd1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5667bd141548a9279e5db64c7bc1b96716f4f14a3af37d23d6ac816aad05e39"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 13:29:03"
  condition:
    hash.sha256(0, filesize) == "d5667bd141548a9279e5db64c7bc1b96716f4f14a3af37d23d6ac816aad05e39"
}

rule MalwareBazaar_unknown_078_7677c77d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57"
    family = "unknown"
    file_name = "7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57"
    file_type = "elf"
    first_seen = "2026-12-01 13:18:12"
  condition:
    hash.sha256(0, filesize) == "7677c77d7fb24b806a9e47b26c0eed063ded3af451c1f8b9bb390245f916da57"
}

rule MalwareBazaar_unknown_079_e9d0f75f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9d0f75faaf0c2785f5706a21813ce5221636a2a3f0dc433108aa4281e287b8d"
    family = "unknown"
    file_name = "macho_e9d0f75faaf0.bin"
    file_type = "macho"
    first_seen = "2026-12-01 13:18:02"
  condition:
    hash.sha256(0, filesize) == "e9d0f75faaf0c2785f5706a21813ce5221636a2a3f0dc433108aa4281e287b8d"
}

rule MalwareBazaar_unknown_080_379d12ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "379d12ef3232e827e2d09e2ee51b71fd8848aec6035e8ff1dc09aa2802c8794f"
    family = "unknown"
    file_name = "SystemHelper.exe"
    file_type = "exe"
    first_seen = "2026-12-01 12:54:37"
  condition:
    hash.sha256(0, filesize) == "379d12ef3232e827e2d09e2ee51b71fd8848aec6035e8ff1dc09aa2802c8794f"
}

rule MalwareBazaar_unknown_081_f7cde07d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7cde07df32b60c9aac2e598bf19efce8247a4d1348d96b64f744d55bed02130"
    family = "unknown"
    file_name = "f7cde07df32b60c9.html"
    file_type = "html"
    first_seen = "2026-12-01 12:48:21"
  condition:
    hash.sha256(0, filesize) == "f7cde07df32b60c9aac2e598bf19efce8247a4d1348d96b64f744d55bed02130"
}

rule MalwareBazaar_Mirai_082_6dd62e01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6dd62e01aa07467bc44f9646e2d7e02dd5ec196ff4e53159340c95bd5867cac0"
    family = "Mirai"
    file_name = "Yboats.arm7"
    file_type = "elf"
    first_seen = "2026-12-01 12:48:03"
  condition:
    hash.sha256(0, filesize) == "6dd62e01aa07467bc44f9646e2d7e02dd5ec196ff4e53159340c95bd5867cac0"
}

rule MalwareBazaar_Mirai_083_f7446117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f744611700fb51094f72b513fb7d19a312c457bb1996574e53dedcca76c12b03"
    family = "Mirai"
    file_name = "main_nr"
    file_type = "elf"
    first_seen = "2026-12-01 12:46:05"
  condition:
    hash.sha256(0, filesize) == "f744611700fb51094f72b513fb7d19a312c457bb1996574e53dedcca76c12b03"
}

rule MalwareBazaar_Prometei_084_de7f881c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de7f881c925d6b72c74032922a39764dfc6e37c1122619519bff27fa32478321"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:45:05"
  condition:
    hash.sha256(0, filesize) == "de7f881c925d6b72c74032922a39764dfc6e37c1122619519bff27fa32478321"
}

rule MalwareBazaar_Mirai_085_5b8c95cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b8c95cce4e21bc441fd1cd104cb5fd1a47ca4ca24b3e7d46f61ba83ff06c691"
    family = "Mirai"
    file_name = "Yboats.arm64"
    file_type = "elf"
    first_seen = "2026-12-01 12:42:04"
  condition:
    hash.sha256(0, filesize) == "5b8c95cce4e21bc441fd1cd104cb5fd1a47ca4ca24b3e7d46f61ba83ff06c691"
}

rule MalwareBazaar_unknown_086_380a5990
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2"
    family = "unknown"
    file_name = "380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2"
    file_type = "apk"
    first_seen = "2026-12-01 12:40:45"
  condition:
    hash.sha256(0, filesize) == "380a5990ce96e0b17fda9b50e66cedf879bd529fe18ba099c6a29ebbc3aa5bf2"
}

rule MalwareBazaar_unknown_087_17d88098
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b"
    family = "unknown"
    file_name = "17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b"
    file_type = "gz"
    first_seen = "2026-12-01 12:40:32"
  condition:
    hash.sha256(0, filesize) == "17d88098cb8fd3814c4b14c86608ed2cf173da1787e6cda7cbc6cf5cac53516b"
}

rule MalwareBazaar_unknown_088_03d4a05c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c"
    family = "unknown"
    file_name = "03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c"
    file_type = "sh"
    first_seen = "2026-12-01 12:40:12"
  condition:
    hash.sha256(0, filesize) == "03d4a05c759efd4df78bf09b0a84f888e6ea86a0877c8e1ab0ce032fe909ec6c"
}

rule MalwareBazaar_Mirai_089_8f28ef2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f28ef2d7d161fc6a2f267fb7caa3fd6235a95dfc16d58518533fbb5e2ff86fc"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-01 12:37:04"
  condition:
    hash.sha256(0, filesize) == "8f28ef2d7d161fc6a2f267fb7caa3fd6235a95dfc16d58518533fbb5e2ff86fc"
}

rule MalwareBazaar_Mirai_090_d5928a01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5928a01f07cf1695659a090aca33c59cf0330c5e5656caede615b43755faf0c"
    family = "Mirai"
    file_name = "Yboats.mpsl"
    file_type = "elf"
    first_seen = "2026-12-01 12:34:09"
  condition:
    hash.sha256(0, filesize) == "d5928a01f07cf1695659a090aca33c59cf0330c5e5656caede615b43755faf0c"
}

rule MalwareBazaar_Prometei_091_130ee298
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "130ee29861395ceb823a41673eece8b261febeb60d7325c080cdf57a402592de"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:34:06"
  condition:
    hash.sha256(0, filesize) == "130ee29861395ceb823a41673eece8b261febeb60d7325c080cdf57a402592de"
}

rule MalwareBazaar_Prometei_092_85148c80
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85148c80160611ebbda276677714430c74e044e3d743a77b6922f1ca15d9b137"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:34:04"
  condition:
    hash.sha256(0, filesize) == "85148c80160611ebbda276677714430c74e044e3d743a77b6922f1ca15d9b137"
}

rule MalwareBazaar_Prometei_093_8ce4fd3f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ce4fd3f702a0ddded52f41a30a5fc0ab6fbd125a547e39d060df9a6f2e79358"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:29:03"
  condition:
    hash.sha256(0, filesize) == "8ce4fd3f702a0ddded52f41a30a5fc0ab6fbd125a547e39d060df9a6f2e79358"
}

rule MalwareBazaar_Olympic_094_ce03e3f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd"
    family = "Olympic"
    file_name = "ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd.exe"
    file_type = "exe"
    first_seen = "2026-12-01 12:28:32"
  condition:
    hash.sha256(0, filesize) == "ce03e3f521e4fb79def19654a3d9b99119ec127004b7760927cc7d198161b7fd"
}

rule MalwareBazaar_Prometei_095_907df967
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "907df967f9e7d5c42653cfc7fc9b2fb14b4e1e10ef79e9775d1bbac2fd69dbe5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:24:04"
  condition:
    hash.sha256(0, filesize) == "907df967f9e7d5c42653cfc7fc9b2fb14b4e1e10ef79e9775d1bbac2fd69dbe5"
}

rule MalwareBazaar_unknown_096_e9647892
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9647892ba5855895f6d9ad5423d888702f8e899e91c17f9f0c2f704e30040bd"
    family = "unknown"
    file_name = "pwnbeacon_amd64"
    file_type = "elf"
    first_seen = "2026-12-01 12:23:05"
  condition:
    hash.sha256(0, filesize) == "e9647892ba5855895f6d9ad5423d888702f8e899e91c17f9f0c2f704e30040bd"
}

rule MalwareBazaar_Mirai_097_d8c8f320
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8c8f320d65c326bc262bacd6c73b838ce4b24966bec7174dfc2475e9af387f8"
    family = "Mirai"
    file_name = "Yboats.mips"
    file_type = "elf"
    first_seen = "2026-12-01 12:18:08"
  condition:
    hash.sha256(0, filesize) == "d8c8f320d65c326bc262bacd6c73b838ce4b24966bec7174dfc2475e9af387f8"
}

rule MalwareBazaar_Prometei_098_e60f898e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e60f898eac1a1a7f0eb187ffc777c582c2d000436f36bcc9ae753865769e46e6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:18:05"
  condition:
    hash.sha256(0, filesize) == "e60f898eac1a1a7f0eb187ffc777c582c2d000436f36bcc9ae753865769e46e6"
}

rule MalwareBazaar_Mirai_099_19e4e7c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19e4e7c9c1e5cc1e34b3755e3c6a5a1ccb3bbb6e387b88654f5bc1b869f97884"
    family = "Mirai"
    file_name = "Yboats.x64"
    file_type = "elf"
    first_seen = "2026-12-01 12:17:07"
  condition:
    hash.sha256(0, filesize) == "19e4e7c9c1e5cc1e34b3755e3c6a5a1ccb3bbb6e387b88654f5bc1b869f97884"
}

rule MalwareBazaar_Prometei_100_ef725a60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef725a607649844a3a6519e43d8cd4eb8b309b65e14fbac6b5e8bc20fef0b0d3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-01 12:17:05"
  condition:
    hash.sha256(0, filesize) == "ef725a607649844a3a6519e43d8cd4eb8b309b65e14fbac6b5e8bc20fef0b0d3"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
