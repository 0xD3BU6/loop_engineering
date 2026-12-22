# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-22

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 650 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 650 |
| Unique family labels | 16 |
| Unique file types | 7 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 33 |
| Mirai | 27 |
| Foxveil | 15 |
| Prometei | 7 |
| Hajime | 3 |
| njrat | 3 |
| RemusStealer | 2 |
| ValleyRAT | 2 |
| BlueFox | 1 |
| Efimer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 54 |
| exe | 15 |
| macho | 15 |
| sh | 8 |
| apk | 6 |
| msi | 1 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `d27cb40d52074411`

| Field | Value |
|---|---|
| SHA-256 | `d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df` |
| Family label | `unknown` |
| File name | `d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df` |
| File type | `elf` |
| First seen | `2026-12-22 06:44:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ee71ba91384ee767fd186ce8193c58de` |
| SHA-1 | `fcc77c0567ca0965b1f8cca16baa8f0428472fc0` |
| SHA-256 | `d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df` |
| SHA3-384 | `f821b9d22745c90eb2fe892fb83f2a050c6baacafe7f5999fc7a9fa52fb7e61ee866fce68bd882cea071d2fac2769877` |
| TLSH | `T1C163F786BC918A9695C423BBB97D81CE331337B8D2DF7103DD141F18B6CA94F0E6A952` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3L2:T2s/ITo7WCkybotgsJ913DhrbW4Uy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_d27cb40d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df"
    family = "unknown"
    file_name = "d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df"
    file_type = "elf"
    first_seen = "2026-12-22 06:44:20"
  condition:
    hash.sha256(0, filesize) == "d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df"
}
```

### Sample 2: `579f6627f9308a40`

| Field | Value |
|---|---|
| SHA-256 | `579f6627f9308a405d480d819205afee654c996ca9d1c3f868e0d78ffced4019` |
| Family label | `Mirai` |
| File name | `kworkerd-scsi` |
| File type | `elf` |
| First seen | `2026-12-22 06:40:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78ae8b76ee9afe13659f280d22ef72df` |
| SHA-1 | `4c775e6ae21352552205f6896498ba182cdaae50` |
| SHA-256 | `579f6627f9308a405d480d819205afee654c996ca9d1c3f868e0d78ffced4019` |
| SHA3-384 | `319e51ac9daf5bdeaa8aff115904c5527594ab89e197f2510e16171edf1f8efa58ff4d999447612f5b49808ab3d40ea2` |
| TLSH | `T197947D83F500CE7EF44BD2FF8A435956A130AF7504120AA6F296BC99DA3B1D65832F49` |
| SSDEEP | `6144:i3s4bU9Tb4qAv0Q6WHAMD2TrJwMRBhuUEsSnbLG1c/8PgcGHRJ1c7xXbyasLpyhP:AeWjKqPRqRVA3wZec` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_002_579f6627
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "579f6627f9308a405d480d819205afee654c996ca9d1c3f868e0d78ffced4019"
    family = "Mirai"
    file_name = "kworkerd-scsi"
    file_type = "elf"
    first_seen = "2026-12-22 06:40:11"
  condition:
    hash.sha256(0, filesize) == "579f6627f9308a405d480d819205afee654c996ca9d1c3f868e0d78ffced4019"
}
```

### Sample 3: `fdfe0cd8ed7b5174`

| Field | Value |
|---|---|
| SHA-256 | `fdfe0cd8ed7b517454196c17390878e01bf3c26ed37c82019789246a26a99708` |
| Family label | `Mirai` |
| File name | `kworkerd-crypto` |
| File type | `elf` |
| First seen | `2026-12-22 06:40:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38391579ab02bb6ae0f4d09bbbc58922` |
| SHA-1 | `cf7230fdc952f2d2db213d61b7f5a26bc6fb5e23` |
| SHA-256 | `fdfe0cd8ed7b517454196c17390878e01bf3c26ed37c82019789246a26a99708` |
| SHA3-384 | `e2d0ac8e3f5052918af706dabd67c1837348fe05403bd945123667d8798d42009bec68a46065792ff109448fcf1f25c4` |
| TLSH | `T1A984AF22D8316F1AC137A4F0B876CEBC4F527C924D471DEAE6BAD9A44143EC8B941778` |
| SSDEEP | `6144:ZQ9dBSQQu2V2/jgUX1RE7DGUiZ9o9TEFRBifuCQ/99eovTkZGMMICj:ZQpjQzygaE7DGUiZitEVifuCQ/SoOk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_fdfe0cd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdfe0cd8ed7b517454196c17390878e01bf3c26ed37c82019789246a26a99708"
    family = "Mirai"
    file_name = "kworkerd-crypto"
    file_type = "elf"
    first_seen = "2026-12-22 06:40:08"
  condition:
    hash.sha256(0, filesize) == "fdfe0cd8ed7b517454196c17390878e01bf3c26ed37c82019789246a26a99708"
}
```

### Sample 4: `ca6d6555b3496126`

| Field | Value |
|---|---|
| SHA-256 | `ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439` |
| Family label | `BlueFox` |
| File name | `vmware.exe` |
| File type | `exe` |
| First seen | `2026-12-22 06:39:19` |
| Reporter | `5kidRoot` |
| Tags | `BlueFox, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ba988f1d4512bec1c0db495af323c2f` |
| SHA-1 | `4d9ac54efb3edb7d7614f489228ff4e279d011a1` |
| SHA-256 | `ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439` |
| SHA3-384 | `9471bbd2d903a2068f0bb81d892b4d0e2211129ff8e8f7be51b4f6bbbbf01c5dd64d50a0509bd0097941b35f61d27482` |
| IMPHASH | `cb03cbc0ed7a535fe73b92bd9c772da6` |
| TLSH | `T10974A1D62E844822D66916F1D03FD1309233A6F160729ECAFD4F1E687B4E2B0DD2DA75` |
| SSDEEP | `6144:1eCX6QOWdGgJ1WJbNGQ2tdKbL6yT9Ap+mty5bH:ECTGvRGQidtk9AO5bH` |
| ICON-DHASH | `882c6e4d4d89cb6e` |

#### Technical Assessment

- The sample is tracked as `BlueFox` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_BlueFox_004_ca6d6555
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439"
    family = "BlueFox"
    file_name = "vmware.exe"
    file_type = "exe"
    first_seen = "2026-12-22 06:39:19"
  condition:
    hash.sha256(0, filesize) == "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439"
}
```

### Sample 5: `0f181b1c860b44a0`

| Field | Value |
|---|---|
| SHA-256 | `0f181b1c860b44a067c138c2d78ead3142d4eb00ff2bdeb5522da3f964e7d843` |
| Family label | `Mirai` |
| File name | `kworkerd-softirq` |
| File type | `elf` |
| First seen | `2026-12-22 06:39:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a7f295fb3fe61ab0e07ec7e519c64708` |
| SHA-1 | `d5b133b183ae7c6b5485673613837ad58c17d1a1` |
| SHA-256 | `0f181b1c860b44a067c138c2d78ead3142d4eb00ff2bdeb5522da3f964e7d843` |
| SHA3-384 | `694a2360b3199eb0215bede7cb982b2a424f7226b4329fa2b57213360c0403354671f51ee87b2424a776d06679097311` |
| TLSH | `T1A4A41916BD818B16C5C496BAFF6E925D33132BB8D2DE3103CD24AF65378A89F0E27151` |
| TELFHASH | `t1f6d0a73586daa1d571c55f9850fc821619f0f4b71e8030d01b4cedee47179d05448e13` |
| SSDEEP | `12288:IiURSEI4jIdAhQsf2jLcyLdOcXZoEa+lHqos1RMz:IZGNlLAR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_0f181b1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f181b1c860b44a067c138c2d78ead3142d4eb00ff2bdeb5522da3f964e7d843"
    family = "Mirai"
    file_name = "kworkerd-softirq"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:17"
  condition:
    hash.sha256(0, filesize) == "0f181b1c860b44a067c138c2d78ead3142d4eb00ff2bdeb5522da3f964e7d843"
}
```

### Sample 6: `d4251c74ef0a2fd3`

| Field | Value |
|---|---|
| SHA-256 | `d4251c74ef0a2fd3c86fd2c5d32cf6337e8d12b3fc0860144ecc79c18ab752ec` |
| Family label | `Mirai` |
| File name | `kworkerd-mm` |
| File type | `elf` |
| First seen | `2026-12-22 06:39:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed80586a99a89edd1d6cb2bf9420b76e` |
| SHA-1 | `7a6d5d0aaeaab121df65184c3bcaac043172741d` |
| SHA-256 | `d4251c74ef0a2fd3c86fd2c5d32cf6337e8d12b3fc0860144ecc79c18ab752ec` |
| SHA3-384 | `fede1a9449f9424750b3a2ff3814f6d09e6068a17699cf5d7812de65945d6101964b823d2f15ee60fd9d04230c98c874` |
| TLSH | `T1E7944926B5764E0BC4C0E57767F78331F1F26B8A28FC860A7D615E9C6F2428035A63B5` |
| SSDEEP | `6144:B5yGILf/a3zKcfkWRK+LRtCob31j+cWkIU5Jg6Lh3P/YCetFChuZ2McEDFMH:dMfC3GcfkWRK+LR4q15dfg4h3Ixx5u` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_d4251c74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4251c74ef0a2fd3c86fd2c5d32cf6337e8d12b3fc0860144ecc79c18ab752ec"
    family = "Mirai"
    file_name = "kworkerd-mm"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:14"
  condition:
    hash.sha256(0, filesize) == "d4251c74ef0a2fd3c86fd2c5d32cf6337e8d12b3fc0860144ecc79c18ab752ec"
}
```

### Sample 7: `cc27c152e4d16b9f`

| Field | Value |
|---|---|
| SHA-256 | `cc27c152e4d16b9fa056f3cbd4de8a73a4b0cb6100efbe9d19193a7610f1fdbd` |
| Family label | `Mirai` |
| File name | `kworkerd-irq` |
| File type | `elf` |
| First seen | `2026-12-22 06:39:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `39e7916dfd7614e6d442772698d08e2e` |
| SHA-1 | `e2079b8281133dd7d0d06e7d13e115cd8907e54b` |
| SHA-256 | `cc27c152e4d16b9fa056f3cbd4de8a73a4b0cb6100efbe9d19193a7610f1fdbd` |
| SHA3-384 | `926722e079b7c32fb5e567b7f98deebbc8caa46ec9d95fc68c144a3d823c1337f3db7ee43fefe56fd7ae1012e1a2302f` |
| TLSH | `T1CA942919BD419F17C5D597BAFBAE429C331667A8C6EE3003C9146FA5338A89F0E37241` |
| TELFHASH | `t1f3d02335006ab4e430c45802c7fee1010650c44a8c7572d11dca6d5d4f51453a0f4b10` |
| SSDEEP | `12288:SMvwSzcXag89MnwOLf9T2biUX4mRGNnuV:SdT2Z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_cc27c152
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc27c152e4d16b9fa056f3cbd4de8a73a4b0cb6100efbe9d19193a7610f1fdbd"
    family = "Mirai"
    file_name = "kworkerd-irq"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:11"
  condition:
    hash.sha256(0, filesize) == "cc27c152e4d16b9fa056f3cbd4de8a73a4b0cb6100efbe9d19193a7610f1fdbd"
}
```

### Sample 8: `a880714c7cf268f1`

| Field | Value |
|---|---|
| SHA-256 | `a880714c7cf268f1d2933f9ee14a009bea28a754fef4b27c32fabb92980354c8` |
| Family label | `Mirai` |
| File name | `kworkerd-irq-bal` |
| File type | `elf` |
| First seen | `2026-12-22 06:39:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c2e89a9eea60d40e9dafa4961fc4872c` |
| SHA-1 | `0450dd70f31ddd62fd88b863c1bf4380eaa644d7` |
| SHA-256 | `a880714c7cf268f1d2933f9ee14a009bea28a754fef4b27c32fabb92980354c8` |
| SHA3-384 | `4d4527a675b8fab4c97f751da0eafc46d9f448fbac831af423bad570ed0ee440a1dfc78f562b973828f43141f3de51bd` |
| TLSH | `T1CE942919BD819F17C5D596BAFBAE429C331767A8D6EE3103C9146FA0338A49F0E37241` |
| TELFHASH | `t111d0a926022e64d272aaac00d689f24041b0d80fdd8460d12dc91cddd323ae13170acb` |
| SSDEEP | `12288:sj7fjsVK+ePsFgIrZE8t6J424VFQQifK4:sjTYtZE8H` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_a880714c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a880714c7cf268f1d2933f9ee14a009bea28a754fef4b27c32fabb92980354c8"
    family = "Mirai"
    file_name = "kworkerd-irq-bal"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:08"
  condition:
    hash.sha256(0, filesize) == "a880714c7cf268f1d2933f9ee14a009bea28a754fef4b27c32fabb92980354c8"
}
```

### Sample 9: `590eee28ef439721`

| Field | Value |
|---|---|
| SHA-256 | `590eee28ef439721c985bc9efa656fe80e4025149b558db89246892f3299911a` |
| Family label | `Mirai` |
| File name | `kworkerd-writeback` |
| File type | `elf` |
| First seen | `2026-12-22 06:39:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec178112519fbfca2f55a6031acdf00b` |
| SHA-1 | `61f755a7c1ee014855ea00859f6201ac1dcbb86e` |
| SHA-256 | `590eee28ef439721c985bc9efa656fe80e4025149b558db89246892f3299911a` |
| SHA3-384 | `261b4a5e0296ba253554ac97d8782256fee3b249d42bc85f45fd970d30fc5fcce28fd724c550935485ef2d46f6f1c42e` |
| TLSH | `T184946D03B70D0A53E2132DF4253B2BE193EE6DD128B4B2816C4EBE8642F3D719556ADD` |
| SSDEEP | `6144:zUpy6TJCDqGeO0bWohWo+pDrreqnqoBfKxuCjrRn9c5ehZGMMXOLc:f6TUeTbWoD+5RB3CP7c/Yc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_590eee28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "590eee28ef439721c985bc9efa656fe80e4025149b558db89246892f3299911a"
    family = "Mirai"
    file_name = "kworkerd-writeback"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:06"
  condition:
    hash.sha256(0, filesize) == "590eee28ef439721c985bc9efa656fe80e4025149b558db89246892f3299911a"
}
```

### Sample 10: `01e90f5464734ddc`

| Field | Value |
|---|---|
| SHA-256 | `01e90f5464734ddc5e7e6ae3e7c51cc5e23d40f13d852c4caf70344e6cb25951` |
| Family label | `Mirai` |
| File name | `kworkerd-blkcg` |
| File type | `elf` |
| First seen | `2026-12-22 06:39:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a8d34a89c4f5692c143956290aa041d` |
| SHA-1 | `c3b855dac99b6fd8f0988ac8419eeefae68978c1` |
| SHA-256 | `01e90f5464734ddc5e7e6ae3e7c51cc5e23d40f13d852c4caf70344e6cb25951` |
| SHA3-384 | `d66e8883bb45c3e0550e23bb5d1a3888c15c9b6e8f4bc2471f60800639a44389a5d141264911d62def07ad7321aea6e4` |
| TLSH | `T1D3942919BD819F15C5C5A6BAFB6E425933136BB8D2EE3103C9246F6533CA89F0F27142` |
| TELFHASH | `t188d0a701071db8d732d3c5bae1eb32137b74e1b2dc10a8e594c42dea55734a2c415a5f` |
| SSDEEP | `12288:gEhuWOlqvWdTBqUeI0Jbt4W9xeaSuZC8myqJ84A8umI:gqOb9D0GPem` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_01e90f54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01e90f5464734ddc5e7e6ae3e7c51cc5e23d40f13d852c4caf70344e6cb25951"
    family = "Mirai"
    file_name = "kworkerd-blkcg"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:03"
  condition:
    hash.sha256(0, filesize) == "01e90f5464734ddc5e7e6ae3e7c51cc5e23d40f13d852c4caf70344e6cb25951"
}
```

### Sample 11: `b8615e053aa14736`

| Field | Value |
|---|---|
| SHA-256 | `b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890` |
| Family label | `unknown` |
| File name | `b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890.apk` |
| File type | `apk` |
| First seen | `2026-12-22 06:36:50` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd80f014b39d8df4c00240df70a54094` |
| SHA-1 | `9a7509936aa373d16ca7fab3c9a1b9aa494a09db` |
| SHA-256 | `b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890` |
| SHA3-384 | `7fae5de0bd768818388490c5bb6c0cd1a3c7ba2a7d565fb98bcb9b8dedf001cc0e8644a5b59d93d1f84768594678dbc4` |
| TLSH | `T113A6229AE318502FF8B7153249BA5331E7674D1788C7ABC72A44362C6D7B6890F4DBC8` |
| SSDEEP | `196608:PTPQt0jnNPDd8PRDEEXtNvt2z1fEV70Y+ticF9+f1BJvRW:PL7TNPB81ltNv0z1fxY+0EYN7vRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_b8615e05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890"
    family = "unknown"
    file_name = "b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890.apk"
    file_type = "apk"
    first_seen = "2026-12-22 06:36:50"
  condition:
    hash.sha256(0, filesize) == "b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890"
}
```

### Sample 12: `cf4dd00a20eb4ded`

| Field | Value |
|---|---|
| SHA-256 | `cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a` |
| Family label | `RemusStealer` |
| File name | `cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a.exe` |
| File type | `exe` |
| First seen | `2026-12-22 06:23:17` |
| Reporter | `5kidRoot` |
| Tags | `exe, Remus, RemusStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d174522cf7b68eaf768c93f74faa2fae` |
| SHA-1 | `eadb57028fb307e932b1d73eb3912ce18f2f3c5c` |
| SHA-256 | `cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a` |
| SHA3-384 | `98397c6e846fe70299aba1314acb6b35a9e3fe29da107126e416ed239d425311699df5e6b4e74a138cc33dca8021883d` |
| IMPHASH | `7272f993d9cbb5e5cefe279f154efff9` |
| TLSH | `T172443B6BD353B5FCE956C07892666316B731B9384320DEFB039683319E23AC0AE78575` |
| SSDEEP | `3072:US9ELHvbJDysCQ3q0kE0GogmiwFa/0b4Fj7ENCqF7ikgvxiOycp:USGP1p20vWgUYM0Fmg/xiOy` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_012_cf4dd00a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a"
    family = "RemusStealer"
    file_name = "cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a.exe"
    file_type = "exe"
    first_seen = "2026-12-22 06:23:17"
  condition:
    hash.sha256(0, filesize) == "cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a"
}
```

### Sample 13: `1afccb1b062fb0de`

| Field | Value |
|---|---|
| SHA-256 | `1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc` |
| Family label | `RemusStealer` |
| File name | `optimizer.exe` |
| File type | `exe` |
| First seen | `2026-12-22 05:54:38` |
| Reporter | `LoneNco` |
| Tags | `dropper-payload, exe, minecraft, packed, RemusStealer, x64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `23dc19c6351895da231eafcee7bfa79b` |
| SHA-1 | `68823a3889208ac9e429102b637254f1915e0904` |
| SHA-256 | `1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc` |
| SHA3-384 | `e23e7485a6d350c4050fe4e9b055916a74f24272020c374092d22d1df8d5f744f940258f4bb21dafc56a1d2548210888` |
| IMPHASH | `d8ce9265688814d7668aee64b742db57` |
| TLSH | `T1DA04D06BC7EB90FAD1BFA571C9D00623B127BE64433285A743E233B89E35342A457752` |
| SSDEEP | `3072:gJzvuS3S2srrBOLPQunDSjmoazVi7Vm2/zIn9hdUkBABjLSt2L:yv1C2cr6PQunDISzViwjLdUhj` |
| ICON-DHASH | `d4a229a9a92992c4` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_013_1afccb1b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc"
    family = "RemusStealer"
    file_name = "optimizer.exe"
    file_type = "exe"
    first_seen = "2026-12-22 05:54:38"
  condition:
    hash.sha256(0, filesize) == "1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc"
}
```

### Sample 14: `b17b059da6853531`

| Field | Value |
|---|---|
| SHA-256 | `b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0` |
| Family label | `Efimer` |
| File name | `getter.php` |
| File type | `exe` |
| First seen | `2026-12-22 05:52:31` |
| Reporter | `iamaachum` |
| Tags | `ClickFix, Efimer, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `02acf406d6562dc90865a075603c8e69` |
| SHA-1 | `167fa46b9bd8c7ad7509bf0b8ce2c12ca1b01f53` |
| SHA-256 | `b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0` |
| SHA3-384 | `736aaebd1d751380ae485b7c0d1c6579952984e8e4d579f6d9c78a74c1ce6324230717b42836402f550b635f04eb2116` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10A550193A185B17DC612E93C8DE66ACF51F2E4D22351F1033092B794899CC9E6E163FB` |
| SSDEEP | `24576:VhjBvcosYeH1OdcV9QrmbtyR6K+0cwbQ6OLkauLWLWRF+EFFO1u8i:dvcKeHAdcVimJyRJQ6yeLFRVE5i` |

#### Technical Assessment

- The sample is tracked as `Efimer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Efimer_014_b17b059d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0"
    family = "Efimer"
    file_name = "getter.php"
    file_type = "exe"
    first_seen = "2026-12-22 05:52:31"
  condition:
    hash.sha256(0, filesize) == "b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0"
}
```

### Sample 15: `0dee8daad3f11fb6`

| Field | Value |
|---|---|
| SHA-256 | `0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6` |
| Family label | `Hajime` |
| File name | `.i` |
| File type | `elf` |
| First seen | `2026-12-22 05:51:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d57ff6f59225dcad01ef5a7ae39fec3f` |
| SHA-1 | `bebfed575ca8b2f585e2344c691fbf1688fbea0b` |
| SHA-256 | `0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6` |
| SHA3-384 | `f50cc39bc55ca8c90f573e268bdbe0d3a44503efc601ddb1550362f6e150c6fcbdb3b4be41fc1ce49d1c4d25a8b69dd4` |
| TLSH | `T1277312E01BB5178C1236E8383BDD306E9124722A329E39646D97518EF917703A673DBD` |
| SSDEEP | `1536:87vbq1lGAXSEYQjbChaAU2yU23M51DjZgSQAvcYkFtZTjzBr:8D+CAXFYQChaAUk5ljnQssN` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_015_0dee8daa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-22 05:51:03"
  condition:
    hash.sha256(0, filesize) == "0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6"
}
```

### Sample 16: `46a230a230e34329`

| Field | Value |
|---|---|
| SHA-256 | `46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08` |
| Family label | `unknown` |
| File name | `311ee05ef0074f87b95b91197764126c.MSG` |
| File type | `exe` |
| First seen | `2026-12-22 05:50:48` |
| Reporter | `ni_fi_70` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1e556d50eda47f59b5837e93ca87893` |
| SHA-1 | `3b673009248c96c40b5e4deb58b2edcd2bd1f846` |
| SHA-256 | `46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08` |
| SHA3-384 | `8b1e5506a4a0f434fc9515577aa580ece9063a9666d2b715a802572877314add2c0a0b406c68f25776d3038e88abeab4` |
| IMPHASH | `cbe375a2d5629c84e908133112335724` |
| TLSH | `T1B9A23A03E7F155BDC065C3794A1BA932E6FE3C481631729B6BD15B133EB5B1062A8372` |
| SSDEEP | `384:SSNEYMHQNDo7EkmvBvxG1j+/nQPXNEsLCQQN5WW0W:r3QyBQaSXN9TQZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_46a230a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08"
    family = "unknown"
    file_name = "311ee05ef0074f87b95b91197764126c.MSG"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:48"
  condition:
    hash.sha256(0, filesize) == "46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08"
}
```

### Sample 17: `ff40bdce7780e6e8`

| Field | Value |
|---|---|
| SHA-256 | `ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b` |
| Family label | `unknown` |
| File name | `entity-XkZN2qEY` |
| File type | `exe` |
| First seen | `2026-12-22 05:50:46` |
| Reporter | `ni_fi_70` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ee059672347144a842ea255f8c0ccda3` |
| SHA-1 | `1bbb0b84070a0b4aff211cebfef59c868bdfecd3` |
| SHA-256 | `ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b` |
| SHA3-384 | `000a943e157f7bcc60e0a90aa6089ce1764eb27ae5f919f9b253031cad41d6e45a2b1c1b3726d0a040fe9f6e31c35891` |
| IMPHASH | `cbe375a2d5629c84e908133112335724` |
| TLSH | `T110924A03EBF0A6BDC479C375961BA526D6BE7C086731729F6BD00B033DA5B5022A8361` |
| SSDEEP | `384:i/dE3XyowSUOsLEk+vhvxq6S1X+cRsgP3erXQdSSCWW0W:soXHMmhfHcfwQsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_ff40bdce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b"
    family = "unknown"
    file_name = "entity-XkZN2qEY"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:46"
  condition:
    hash.sha256(0, filesize) == "ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b"
}
```

### Sample 18: `efd85a0b45c52280`

| Field | Value |
|---|---|
| SHA-256 | `efd85a0b45c522805f7d39f6c67224b399e5f8c0ab10cc0b298d719dca0645a3` |
| Family label | `unknown` |
| File name | `24b0587ec58e472886b27d5da7d9d6a5.MSG` |
| File type | `exe` |
| First seen | `2026-12-22 05:50:43` |
| Reporter | `ni_fi_70` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be657f0dcd9a00997bfb520f1879aa28` |
| SHA-1 | `0f9979896f3ede1f6027d1f133735b50a83ceed6` |
| SHA-256 | `efd85a0b45c522805f7d39f6c67224b399e5f8c0ab10cc0b298d719dca0645a3` |
| SHA3-384 | `f00d7b05b788c457fc1b0bef3a7523d319cf714a9256c8160130e8274259bb98660cc575c789fd0e7dd89791755e060f` |
| IMPHASH | `cbe375a2d5629c84e908133112335724` |
| TLSH | `T1A1A22903EBF155BDC075C379461BA932EABE3C481631729B6BD15B133DA5B20A2B8371` |
| SSDEEP | `384:ZSNE/84Q/aMU7EkmvBvxprCFRvWZPXNQsiLQQN5WW0W:8QfyBbrauXNgUQZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_efd85a0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efd85a0b45c522805f7d39f6c67224b399e5f8c0ab10cc0b298d719dca0645a3"
    family = "unknown"
    file_name = "24b0587ec58e472886b27d5da7d9d6a5.MSG"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:43"
  condition:
    hash.sha256(0, filesize) == "efd85a0b45c522805f7d39f6c67224b399e5f8c0ab10cc0b298d719dca0645a3"
}
```

### Sample 19: `6f78a2b31c507a8e`

| Field | Value |
|---|---|
| SHA-256 | `6f78a2b31c507a8e03a5a6f02154a7815c6563f3f01b04369ffbf4537ed6bec6` |
| Family label | `unknown` |
| File name | `md5001000134974.tmp` |
| File type | `exe` |
| First seen | `2026-12-22 05:50:40` |
| Reporter | `ni_fi_70` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5faf69a6b71da5238fbc7757602239c7` |
| SHA-1 | `1bad9ede6af4f0869531a7d5f945cebd6610abe2` |
| SHA-256 | `6f78a2b31c507a8e03a5a6f02154a7815c6563f3f01b04369ffbf4537ed6bec6` |
| SHA3-384 | `ab80f337882aa5a5c82ff3398185e803ddffee164fc3c56738c0f148d04483a025b8c3e7e9b186b9c30acadd84b21fb3` |
| IMPHASH | `cbe375a2d5629c84e908133112335724` |
| TLSH | `T193923A03DBF092FDC465C379965B9523DABE3C482631729F6BD04B173EA5B1022A8371` |
| SSDEEP | `384:C/dEW5yXwFlXT9+LEk+vhvxy/FST/cvAs0QrXQdSSCWW0W:Mp5x+mhaIcv5Qsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_6f78a2b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f78a2b31c507a8e03a5a6f02154a7815c6563f3f01b04369ffbf4537ed6bec6"
    family = "unknown"
    file_name = "md5001000134974.tmp"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:40"
  condition:
    hash.sha256(0, filesize) == "6f78a2b31c507a8e03a5a6f02154a7815c6563f3f01b04369ffbf4537ed6bec6"
}
```

### Sample 20: `d0869c85fe891c30`

| Field | Value |
|---|---|
| SHA-256 | `d0869c85fe891c3040594db8ae7212f148061ddb7fc3ad6408361346646dab69` |
| Family label | `unknown` |
| File name | `INBOX-1` |
| File type | `exe` |
| First seen | `2026-12-22 05:50:37` |
| Reporter | `ni_fi_70` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e2f006d610834cccd9caddfa518c908` |
| SHA-1 | `e83772c2558282099b94dfa62f94a2b51b68f714` |
| SHA-256 | `d0869c85fe891c3040594db8ae7212f148061ddb7fc3ad6408361346646dab69` |
| SHA3-384 | `5fbc9b6bfb392f5d68d0ffe7132fd539ebc7b33b8d789a110bc7a83babd90871ddd984868018d3511268d3f43d7673db` |
| IMPHASH | `cbe375a2d5629c84e908133112335724` |
| TLSH | `T1A0A23A03EBF155BDC075C379461B5933DABE7C485231729B6BD15B023EA5B20A2B8371` |
| SSDEEP | `384:VSNEmY4QCahz7EkmvBvxPCFZtPPXN1sMUQQN5WW0W:ARKyBJsHXNzVQZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_d0869c85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0869c85fe891c3040594db8ae7212f148061ddb7fc3ad6408361346646dab69"
    family = "unknown"
    file_name = "INBOX-1"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:37"
  condition:
    hash.sha256(0, filesize) == "d0869c85fe891c3040594db8ae7212f148061ddb7fc3ad6408361346646dab69"
}
```

### Sample 21: `cc399c4f2f029a09`

| Field | Value |
|---|---|
| SHA-256 | `cc399c4f2f029a09ec042599330f75d8696c2c3bc4437a40e8d330d8adc6719a` |
| Family label | `unknown` |
| File name | `agent.sh` |
| File type | `sh` |
| First seen | `2026-12-22 05:50:04` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9648df4ba87ed783ebdfdd210ee815e` |
| SHA-1 | `aff156ff71b165a34d9462b0ff5a9f1292a2d864` |
| SHA-256 | `cc399c4f2f029a09ec042599330f75d8696c2c3bc4437a40e8d330d8adc6719a` |
| SHA3-384 | `7f39e3c75908f10ff08ba4781ab2541a22b2f18cd37775509178c308e78d20899bb503d6b67aa39419f69a1cb893f381` |
| TLSH | `T1CD9236F9914401B687D78CC8BD9D1898D3600C1ADF9BA0821627F2DA77BE2BD460D77B` |
| SSDEEP | `384:aQnGnYWO5/oaRqOtZsQWuicja9rH9FAaFsF3:jnlP7Wup` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_cc399c4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc399c4f2f029a09ec042599330f75d8696c2c3bc4437a40e8d330d8adc6719a"
    family = "unknown"
    file_name = "agent.sh"
    file_type = "sh"
    first_seen = "2026-12-22 05:50:04"
  condition:
    hash.sha256(0, filesize) == "cc399c4f2f029a09ec042599330f75d8696c2c3bc4437a40e8d330d8adc6719a"
}
```

### Sample 22: `39baee281798c97f`

| Field | Value |
|---|---|
| SHA-256 | `39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66` |
| Family label | `GhostBatRAT` |
| File name | `39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66.apk` |
| File type | `apk` |
| First seen | `2026-12-22 05:46:03` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bfc80d9e06137b1b1a2341aececae404` |
| SHA-1 | `5ca3df65bfca9a1d0fdf5ec0d361820a30e811ee` |
| SHA-256 | `39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66` |
| SHA3-384 | `18fe4f39cee2d074f6de7b6b66a26fded057759ec54d685ae08c0134b7d1e01e9f54ef473a88a4ab346960389cc5013c` |
| TLSH | `T1D0D61242FF49483AD8B65475675E123076166DA88B9293C76604B32CBCF7AD88F3DBC0` |
| SSDEEP | `393216:bDw8YzxMUOd0ZGkUTBHvIBue95AryQL9eD:QnNMUOiZwVIBbqyQhe` |

#### Technical Assessment

- The sample is tracked as `GhostBatRAT` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_GhostBatRAT_022_39baee28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66"
    family = "GhostBatRAT"
    file_name = "39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66.apk"
    file_type = "apk"
    first_seen = "2026-12-22 05:46:03"
  condition:
    hash.sha256(0, filesize) == "39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66"
}
```

### Sample 23: `1299613cd50b2930`

| Field | Value |
|---|---|
| SHA-256 | `1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca` |
| Family label | `unknown` |
| File name | `1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca.apk` |
| File type | `apk` |
| First seen | `2026-12-22 05:45:23` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `907857083afb6cfb50dd4b9f44dd2af1` |
| SHA-1 | `5e9097413cd6d15050ba6e7427c42ab1abef8791` |
| SHA-256 | `1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca` |
| SHA3-384 | `b146e468358e80d8ff46b491041cd310f2f116b29bd1307cf665fec5b25d850c8728d2341636cd5b93152da97abd90ff` |
| TLSH | `T1AD1733C4AF781326FDA9B178139F04A1B7D1F99FDB401EB8335E4240CF62A46C6A2761` |
| SSDEEP | `196608:xsjpfOQ7YbHu6WSFTeuUp34ZE9MDto/FQHhymqaMlZtZQ6TKanQPRKvaYcn9cEoS:COQEuYgp3vdlVz7lAK0nyEo6/BuLylE4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_1299613c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca"
    family = "unknown"
    file_name = "1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca.apk"
    file_type = "apk"
    first_seen = "2026-12-22 05:45:23"
  condition:
    hash.sha256(0, filesize) == "1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca"
}
```

### Sample 24: `c4de7d641a49bb71`

| Field | Value |
|---|---|
| SHA-256 | `c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad` |
| Family label | `CoinMiner` |
| File name | `ksad` |
| File type | `sh` |
| First seen | `2026-12-22 05:19:03` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `509858ce6f247c3dc1afd8728fa7bfa3` |
| SHA-1 | `943027a442fffff0fe81cea6946d68e40f4411f7` |
| SHA-256 | `c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad` |
| SHA3-384 | `cb5c620d4871f6b100d77188c967191fbeacb55b13325d7f34d02b356e5a633fe30472823443dff74787162aa7d1be1b` |
| TLSH | `T12983D6E1FD34D53136A9C038B6DA01A0EAC7452B052A3854F16E7974AF2C748E1BE77A` |
| SSDEEP | `1536:5xJLFDI5uX6gz1P6GZQw9U0AJ9u2WWWkOZdPPxen4i1NVPjGzkIoh/jZ73qakTf:5x5F16GZQw/WEZdP+d3oh` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_024_c4de7d64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad"
    family = "CoinMiner"
    file_name = "ksad"
    file_type = "sh"
    first_seen = "2026-12-22 05:19:03"
  condition:
    hash.sha256(0, filesize) == "c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad"
}
```

### Sample 25: `53cce9546b2227e6`

| Field | Value |
|---|---|
| SHA-256 | `53cce9546b2227e681f38e24f426106ec082ff28cb0917e66b2b25ddfbc148d4` |
| Family label | `unknown` |
| File name | `.tk` |
| File type | `elf` |
| First seen | `2026-12-22 05:05:14` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `57b81701e59208d89f1db407bf9e4545` |
| SHA-1 | `7a9ba45b1685c1f1aef2ca74b48f46b651936a60` |
| SHA-256 | `53cce9546b2227e681f38e24f426106ec082ff28cb0917e66b2b25ddfbc148d4` |
| SHA3-384 | `557db77dbbd2303669c691cfc349e2d2218694d8c1b1eb7036082c91c494542ee5867355575130d1f1fa330ceeed0d16` |
| TLSH | `T1EAE65C57B9D24952C4E42A37B8BE80C433631EF99B8B12566D19EE383FBE5D80E35704` |
| TELFHASH | `t1996472529c22bb5b4bc40321acf6c5c89357e00709a77ba86fb09377d8db48ca57635b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `196608:GfkELS/Ko7fesIRtOfNDa7uYkwOwqAQp4:WLS/KeIDOl2SYLPJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_53cce954
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53cce9546b2227e681f38e24f426106ec082ff28cb0917e66b2b25ddfbc148d4"
    family = "unknown"
    file_name = ".tk"
    file_type = "elf"
    first_seen = "2026-12-22 05:05:14"
  condition:
    hash.sha256(0, filesize) == "53cce9546b2227e681f38e24f426106ec082ff28cb0917e66b2b25ddfbc148d4"
}
```

### Sample 26: `0deb165601a01182`

| Field | Value |
|---|---|
| SHA-256 | `0deb165601a0118255cc7005933afbaae6b3c3696e22b04105bcbc8c3dd9fe9f` |
| Family label | `unknown` |
| File name | `.tk` |
| File type | `elf` |
| First seen | `2026-12-22 05:05:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5de24e7a7e0fc123aa904fa76542de64` |
| SHA-1 | `d947101f074252f5a4633c2c5fee8fbc0fa045c4` |
| SHA-256 | `0deb165601a0118255cc7005933afbaae6b3c3696e22b04105bcbc8c3dd9fe9f` |
| SHA3-384 | `3a7e1a84cc16d8123b4ca81d5e40490dfc31883e06e8da422126931a60aca3f643b646ad266b750cfdfd0651400e2d07` |
| TLSH | `T147B63A13E96581A9C09ED1348A769223BB717C4C5B3033E76F90FB282F76BD069B9750` |
| TELFHASH | `t1ae326c7559bd35b4b69ad910b3a3b4b4967728a466f834f41033e890ffc1e805ce287b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:51RMOGSALuL/633iiIa1LjHOpdNfVZoJz29dLCEW:5ES5/I3i3+Po7fFLPW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_0deb1656
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0deb165601a0118255cc7005933afbaae6b3c3696e22b04105bcbc8c3dd9fe9f"
    family = "unknown"
    file_name = ".tk"
    file_type = "elf"
    first_seen = "2026-12-22 05:05:07"
  condition:
    hash.sha256(0, filesize) == "0deb165601a0118255cc7005933afbaae6b3c3696e22b04105bcbc8c3dd9fe9f"
}
```

### Sample 27: `37e8a9ed8b4828be`

| Field | Value |
|---|---|
| SHA-256 | `37e8a9ed8b4828be4ccd395e222be21feff7391599462c7d27413e74afe44e76` |
| Family label | `unknown` |
| File name | `.tk` |
| File type | `elf` |
| First seen | `2026-12-22 05:04:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aeeb4040f234e119ea310ae8b32f7687` |
| SHA-1 | `100c6c6438570a49eaca890740db1ce5f08e99a3` |
| SHA-256 | `37e8a9ed8b4828be4ccd395e222be21feff7391599462c7d27413e74afe44e76` |
| SHA3-384 | `bec177c09863a6a77111eaa09ac13d16b0d7b797115d0f44574268f8cc5387ce6b2a44b05f1e8f48828e71c6c9d5968b` |
| TLSH | `T124E69E86BC1D7466DACA75342F7652853239BC044FC2D3167A24BB3DEAF275C8F22261` |
| TELFHASH | `t1be6483529c22bb5b4bc40321acf6c5c84357e00709a77ba86fb09377d8db48da57636b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `393216:YqoKCvwmffOO+xAt4x7/Pu19ZNiqYyqvp2:YqoK4wmffOO+xAt4xLW1WLE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_37e8a9ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37e8a9ed8b4828be4ccd395e222be21feff7391599462c7d27413e74afe44e76"
    family = "unknown"
    file_name = ".tk"
    file_type = "elf"
    first_seen = "2026-12-22 05:04:05"
  condition:
    hash.sha256(0, filesize) == "37e8a9ed8b4828be4ccd395e222be21feff7391599462c7d27413e74afe44e76"
}
```

### Sample 28: `f22b9d214a0be57e`

| Field | Value |
|---|---|
| SHA-256 | `f22b9d214a0be57ee0a7183376610de9679a682dc8488f0957bb90f0e9142999` |
| Family label | `Foxveil` |
| File name | `macho_f22b9d214a0b.bin` |
| File type | `macho` |
| First seen | `2026-12-22 04:50:55` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af96e83f57381bc3bd7a9c50b105581d` |
| SHA-1 | `cdfc2e368b981ad34143f4200ecaedeb758b7baa` |
| SHA-256 | `f22b9d214a0be57ee0a7183376610de9679a682dc8488f0957bb90f0e9142999` |
| SHA3-384 | `e8a47fbe548082999a091693d41fa87f91dfc113a1f90f704525933c7ac94c568cac1b65b28bfbd551420e1da5ee1082` |
| TLSH | `T15C2612404FAE9152E9954073ADC9CB060AB036D1CE88DDE55742929ACF3B3D3B26B1F7` |
| SSDEEP | `49152:zoSgMrFtfeOFwnbCRhE8N5i43wYb7beDzxQuATuD1FY4KKcyeQ9E1w0ZwT2Y7UWu:cSgJXe` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_028_f22b9d21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f22b9d214a0be57ee0a7183376610de9679a682dc8488f0957bb90f0e9142999"
    family = "Foxveil"
    file_name = "macho_f22b9d214a0b.bin"
    file_type = "macho"
    first_seen = "2026-12-22 04:50:55"
  condition:
    hash.sha256(0, filesize) == "f22b9d214a0be57ee0a7183376610de9679a682dc8488f0957bb90f0e9142999"
}
```

### Sample 29: `f520d04152e7acbf`

| Field | Value |
|---|---|
| SHA-256 | `f520d04152e7acbfa03e1884108727b5838daf9bcc03aa6b43fae01797896dec` |
| Family label | `unknown` |
| File name | `a106d4c443d5.elf` |
| File type | `elf` |
| First seen | `2026-12-22 04:49:55` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9526fa48426caf661bb93ee548eb1e64` |
| SHA-1 | `c57f431f786da67811a5726797969e3ba9fdacaa` |
| SHA-256 | `f520d04152e7acbfa03e1884108727b5838daf9bcc03aa6b43fae01797896dec` |
| SHA3-384 | `71c8fa2cf76c38ae9ffcbe89e7a4dd8943f44837b5de23ccd6a65a8c1641b799a377596d6ab397b04dfb89f5ea7de88d` |
| TLSH | `T144F1C56762E498F9E960D4F09B7F304C23F3B0CC82947E7679585A63180EB288A32707` |
| SSDEEP | `96:GE8qsSYxc5o1/jHNAGJE4N40+WDDiTbmLU:GqJobtJE4q0+W/iTbh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_f520d041
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f520d04152e7acbfa03e1884108727b5838daf9bcc03aa6b43fae01797896dec"
    family = "unknown"
    file_name = "a106d4c443d5.elf"
    file_type = "elf"
    first_seen = "2026-12-22 04:49:55"
  condition:
    hash.sha256(0, filesize) == "f520d04152e7acbfa03e1884108727b5838daf9bcc03aa6b43fae01797896dec"
}
```

### Sample 30: `4641fa6e2f366fa1`

| Field | Value |
|---|---|
| SHA-256 | `4641fa6e2f366fa1aa3c4d5fbb0b5a7cf43d1f47822c38a608c90a7d64834c9f` |
| Family label | `unknown` |
| File name | `16dc69ea6883.elf` |
| File type | `elf` |
| First seen | `2026-12-22 04:49:44` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8238985e878d81f0b3f2b366ea2aa2e5` |
| SHA-1 | `6aa31d1143b547590f9395631e88a3a520878e08` |
| SHA-256 | `4641fa6e2f366fa1aa3c4d5fbb0b5a7cf43d1f47822c38a608c90a7d64834c9f` |
| SHA3-384 | `945603178f7143f5bbf57472931ca3685616d2dd1f483ed4f047f6b092155ef770fb937f77a6f2cad6d9d50ba4c29ade` |
| TLSH | `T106518C03C7406EFCC05C2630613B03A183C7E0B987E0073B0C1088043C620690E32C82` |
| SSDEEP | `3:Bnks//xlElq91llXllM/iOYlhtll3llvlZE6vllhlll9tllFXHDXtl7tlNllgltC:BnX//Iqc/SRtwqs7UzqqAvs/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_4641fa6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4641fa6e2f366fa1aa3c4d5fbb0b5a7cf43d1f47822c38a608c90a7d64834c9f"
    family = "unknown"
    file_name = "16dc69ea6883.elf"
    file_type = "elf"
    first_seen = "2026-12-22 04:49:44"
  condition:
    hash.sha256(0, filesize) == "4641fa6e2f366fa1aa3c4d5fbb0b5a7cf43d1f47822c38a608c90a7d64834c9f"
}
```

### Sample 31: `920f5d5aa9e57b00`

| Field | Value |
|---|---|
| SHA-256 | `920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411` |
| Family label | `unknown` |
| File name | `920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411` |
| File type | `elf` |
| First seen | `2026-12-22 04:44:08` |
| Reporter | `anonymous` |
| Tags | `arm, cowrie, elf, go, honeypot, mirai, nyx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5b1d21863ed395bcefed3b40cdcf777` |
| SHA-1 | `43f8a0812c97385fcd7b3259c6a3450b7974cd54` |
| SHA-256 | `920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411` |
| SHA3-384 | `b3d9ace0b6f30ff5b3462bcd830107ddf3af85f8b5fbf8551a3a74901d311583ca90dd3c6c38d3b34ed51f2e3c5d9cb0` |
| TLSH | `T135B50557BD924942C4E43A37ECBE81C433626EB99F8A63165D05FA3C3AFE1D80A35354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:Na/d1tjkVYzmOHHP4wXTDmsaAQAl+IFpbjopFY3f5W7f1goPdPgcJbbo029dNH6r:NuTDQDx2fdqA4q78p` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_920f5d5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411"
    family = "unknown"
    file_name = "920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411"
    file_type = "elf"
    first_seen = "2026-12-22 04:44:08"
  condition:
    hash.sha256(0, filesize) == "920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411"
}
```

### Sample 32: `ff32ac4c36b2ee35`

| Field | Value |
|---|---|
| SHA-256 | `ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a` |
| Family label | `unknown` |
| File name | `ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a.apk` |
| File type | `apk` |
| First seen | `2026-12-22 04:34:14` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92760193573319a425b6d5fb90281160` |
| SHA-1 | `b3f528703e21512cf2673cc3935c438e57c60114` |
| SHA-256 | `ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a` |
| SHA3-384 | `7a4a279c85a173271d22ed2737891e0f2a41131c591c45d0e1a8c3f15821cad58822b3a9608f7702bfbd0cc6f3d2435d` |
| TLSH | `T1221733D05E1C9380DC83557FADAB5A1A378CC02A960E66157ACF8EC1EFB61A5C205F1F` |
| SSDEEP | `393216:8/Y+pvn4UAma5cCA6HbUoURrrYz0Og3axcG4DZEVDoLfmJBxEu:8/Yg4Una5cCA6734rEz0En4NEmbmzJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_ff32ac4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a"
    family = "unknown"
    file_name = "ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a.apk"
    file_type = "apk"
    first_seen = "2026-12-22 04:34:14"
  condition:
    hash.sha256(0, filesize) == "ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a"
}
```

### Sample 33: `b42323587800e99a`

| Field | Value |
|---|---|
| SHA-256 | `b42323587800e99a788519b0803cdc253d1ce262006a5250bb72cd01631d14eb` |
| Family label | `unknown` |
| File name | `.Shw` |
| File type | `sh` |
| First seen | `2026-12-22 04:20:04` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46e30bc743c15c144d66c08ab78f7888` |
| SHA-1 | `b407deb74f629cb6c42c4027db4345f2a7aad5ba` |
| SHA-256 | `b42323587800e99a788519b0803cdc253d1ce262006a5250bb72cd01631d14eb` |
| SHA3-384 | `98d458cb6419a5206d44dc371325398ad2de38c31f2944a97caad20f57f1fd7fdd53003987d3af6c20ed46a064b1265d` |
| TLSH | `T16DE0ABF6BF2448B3F10E89A8F306E2B53442CF5E28B83318400BDD38864D4C4F604728` |
| SSDEEP | `6:hfvgkniSUcJi/jF0AAc3pu6Acvu6Acy+Frv/b3B0kAkyK2cDFEF:ZgknZR3EuQud+xBGK2/F` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_b4232358
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b42323587800e99a788519b0803cdc253d1ce262006a5250bb72cd01631d14eb"
    family = "unknown"
    file_name = ".Shw"
    file_type = "sh"
    first_seen = "2026-12-22 04:20:04"
  condition:
    hash.sha256(0, filesize) == "b42323587800e99a788519b0803cdc253d1ce262006a5250bb72cd01631d14eb"
}
```

### Sample 34: `736f46217fa06323`

| Field | Value |
|---|---|
| SHA-256 | `736f46217fa06323906411979bbe08d56d99df66c853e0115533e0349c0beba5` |
| Family label | `unknown` |
| File name | `upd.exe` |
| File type | `exe` |
| First seen | `2026-12-22 04:18:03` |
| Reporter | `CNGaoLing` |
| Tags | `Downloader, Dropper, exe, Loader, Stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c24deab25f96b811d9cb07939051c2f` |
| SHA-1 | `d814f201b2d1fc81df68cabfa920647a7818b58c` |
| SHA-256 | `736f46217fa06323906411979bbe08d56d99df66c853e0115533e0349c0beba5` |
| SHA3-384 | `5d786464f20c1d3038472b9b3c2c598f65865be0baacaa4c131130cfcef9f5987cddcaa8f28e1a3ff88447e70d5b8417` |
| IMPHASH | `4e2bd2c481372f7ab13b83b63b424e97` |
| TLSH | `T1CB466B07EC9618E6C0AD91328AB29062BB317C895B3163DB1F50F6386F777D0ADB9354` |
| SSDEEP | `49152:yIgqWcB7abMfpqp0Qh0OQYauWbYRA0O7LIRAw3PUA1hjznUKhK5KHzpkU8PJUkfT:ywv99q6k0OsrNoPUADzpkUqf4E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_736f4621
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "736f46217fa06323906411979bbe08d56d99df66c853e0115533e0349c0beba5"
    family = "unknown"
    file_name = "upd.exe"
    file_type = "exe"
    first_seen = "2026-12-22 04:18:03"
  condition:
    hash.sha256(0, filesize) == "736f46217fa06323906411979bbe08d56d99df66c853e0115533e0349c0beba5"
}
```

### Sample 35: `708a816744965212`

| Field | Value |
|---|---|
| SHA-256 | `708a816744965212e51df4d0eea39e0fc102ca295e3908e83caf99ce28c10ab4` |
| Family label | `ValleyRAT` |
| File name | `Snipaste-2.11.msi` |
| File type | `msi` |
| First seen | `2026-12-22 04:14:33` |
| Reporter | `CNGaoLing` |
| Tags | `msi, SilverFox, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9bb88617bed946cbcc66c89c9f27f72c` |
| SHA-1 | `abfe1e7f5d30f425e3b6038f60f8a714c057c56a` |
| SHA-256 | `708a816744965212e51df4d0eea39e0fc102ca295e3908e83caf99ce28c10ab4` |
| SHA3-384 | `50503623e685e0700ad416e07da6348eb589ad0df0629089889c3d82ed5a615470395c9e8c00eb6a1ea300bdd9d529fa` |
| TLSH | `T142F6332ABDA96606D23603779484F7EAC5733D7469B1CE272532F3257132BB346B520C` |
| SSDEEP | `393216:EQZNFLuiUTo8f9UDIrgDm34i9Ky0e7vvUFKyYhK848Oa3bP3W:9NQiUTbf9UDXDwKy0RgRhK8qaLPm` |

#### Technical Assessment

- The sample is tracked as `ValleyRAT` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ValleyRAT_035_708a8167
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "708a816744965212e51df4d0eea39e0fc102ca295e3908e83caf99ce28c10ab4"
    family = "ValleyRAT"
    file_name = "Snipaste-2.11.msi"
    file_type = "msi"
    first_seen = "2026-12-22 04:14:33"
  condition:
    hash.sha256(0, filesize) == "708a816744965212e51df4d0eea39e0fc102ca295e3908e83caf99ce28c10ab4"
}
```

### Sample 36: `621aa2e0dd814a21`

| Field | Value |
|---|---|
| SHA-256 | `621aa2e0dd814a21d418669756b50a22d48a1c588b7826447eda34518dec256a` |
| Family label | `ValleyRAT` |
| File name | `dpinst_x64.in.07.exe` |
| File type | `exe` |
| First seen | `2026-12-22 04:14:00` |
| Reporter | `CNGaoLing` |
| Tags | `exe, PatchedHostLoader, SilverFox, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1af25bcb6eac06fbee8fea9c404b355` |
| SHA-1 | `881b1332ae6f1311bc5be9090050f9c0efa8a777` |
| SHA-256 | `621aa2e0dd814a21d418669756b50a22d48a1c588b7826447eda34518dec256a` |
| SHA3-384 | `b9e9d174739f56de3d766fd393803053f52a538a9c1ae939cea23813c6fbc11e541c72b7a3b5504c87cfdbee6a7e30ed` |
| IMPHASH | `f2c4518b23a0f8a6df9b545d2224e291` |
| TLSH | `T10877F9997B10DD85F942D2306CDBDFA02B35F9B1CEB0CB1732916F256F9E1194EA2098` |
| SSDEEP | `98304:yPTunL/xsifUh9JVmQG5elezL3v0tIn+Sn3l42Jlw09nP7moUnxAOQFKZ8xfesSN:mGdp6cNA3zkQmHa` |
| ICON-DHASH | `71d89e9696cce071` |

#### Technical Assessment

- The sample is tracked as `ValleyRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ValleyRAT_036_621aa2e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "621aa2e0dd814a21d418669756b50a22d48a1c588b7826447eda34518dec256a"
    family = "ValleyRAT"
    file_name = "dpinst_x64.in.07.exe"
    file_type = "exe"
    first_seen = "2026-12-22 04:14:00"
  condition:
    hash.sha256(0, filesize) == "621aa2e0dd814a21d418669756b50a22d48a1c588b7826447eda34518dec256a"
}
```

### Sample 37: `f2b423a3ba5f7fd8`

| Field | Value |
|---|---|
| SHA-256 | `f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a` |
| Family label | `NanoCore` |
| File name | `C47CF3C6BA2576AA8019C7FE0CCCB6D0.exe` |
| File type | `exe` |
| First seen | `2026-12-22 04:10:07` |
| Reporter | `abuse_ch` |
| Tags | `exe, NanoCore, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c47cf3c6ba2576aa8019c7fe0cccb6d0` |
| SHA-1 | `73d73821e5782b1e812f15b99b0ac71e1bb78c29` |
| SHA-256 | `f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a` |
| SHA3-384 | `5fb22acb8c1a01c5c741e91543a312fbd4d6f945295fa6deb919da5794d2d76eb62a48e54acca2db45cb2e2090a113cb` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1EC54BF152BE94A2EE2EF8A79653211138379D2E39DD3F3DE18D450BA4F227D446072E3` |
| SSDEEP | `6144:0LV6Bta6dtJmakIM5CkAgNp/CrKdB74akIM5:0LV6BtpmkLkAI/Crk4k` |

#### Technical Assessment

- The sample is tracked as `NanoCore` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_NanoCore_037_f2b423a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a"
    family = "NanoCore"
    file_name = "C47CF3C6BA2576AA8019C7FE0CCCB6D0.exe"
    file_type = "exe"
    first_seen = "2026-12-22 04:10:07"
  condition:
    hash.sha256(0, filesize) == "f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a"
}
```

### Sample 38: `b49f417247ec5d92`

| Field | Value |
|---|---|
| SHA-256 | `b49f417247ec5d92ab8e21e66a958f76c3707c351e5b7b5081ae9a7f5b7ef36e` |
| Family label | `unknown` |
| File name | `AEONShopping.apk` |
| File type | `apk` |
| First seen | `2026-12-22 04:08:52` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `80bef99bfa61c7638c85eb29ea623508` |
| SHA-1 | `70ff79f7998f612d3b91301dc75ae9eb27be8585` |
| SHA-256 | `b49f417247ec5d92ab8e21e66a958f76c3707c351e5b7b5081ae9a7f5b7ef36e` |
| SHA3-384 | `02fc2657978fcd2739b3ec7cb6fc8455c60db04a54406601eb917ac1eabddca1cc253d830055161a4b1b4a98825f9c49` |
| TLSH | `T18D67335BFB8498BAC4F2933648366725650B9C318B5392C7A904333C68F76D05F9AECD` |
| SSDEEP | `786432:yi/nqdv5iKsa5X7sn5Hhp/9lPT11z02uq:yUq/iZnd9Znxuq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_b49f4172
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b49f417247ec5d92ab8e21e66a958f76c3707c351e5b7b5081ae9a7f5b7ef36e"
    family = "unknown"
    file_name = "AEONShopping.apk"
    file_type = "apk"
    first_seen = "2026-12-22 04:08:52"
  condition:
    hash.sha256(0, filesize) == "b49f417247ec5d92ab8e21e66a958f76c3707c351e5b7b5081ae9a7f5b7ef36e"
}
```

### Sample 39: `b8b0854126f2f3d3`

| Field | Value |
|---|---|
| SHA-256 | `b8b0854126f2f3d37013e524bf9457820a0be6972f4a570ef9722b59ee3d155b` |
| Family label | `unknown` |
| File name | `biccamera.apk` |
| File type | `apk` |
| First seen | `2026-12-22 04:08:24` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c575ccf8a099cee10e45ef26252ef50` |
| SHA-1 | `78cffb595221cec817407db08dddebea6a23d979` |
| SHA-256 | `b8b0854126f2f3d37013e524bf9457820a0be6972f4a570ef9722b59ee3d155b` |
| SHA3-384 | `b0ba7336278981a41c9858d46b4c2456ab43715bc21136ec3690fbaacfef8771fa2883afaabb1288d1c4bcedbfc2a329` |
| TLSH | `T1BE672397FBC4697AF0F2933648352321F6479C218B6392879914723868F76D06F89ECD` |
| SSDEEP | `786432:VTyB80KVReZwvpmUCUbes7RMtmwew9hiWFTX3Hoq:VGdKfkmoUbr7aeJWdXV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_b8b08541
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8b0854126f2f3d37013e524bf9457820a0be6972f4a570ef9722b59ee3d155b"
    family = "unknown"
    file_name = "biccamera.apk"
    file_type = "apk"
    first_seen = "2026-12-22 04:08:24"
  condition:
    hash.sha256(0, filesize) == "b8b0854126f2f3d37013e524bf9457820a0be6972f4a570ef9722b59ee3d155b"
}
```

### Sample 40: `c759bc01327f69c5`

| Field | Value |
|---|---|
| SHA-256 | `c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a` |
| Family label | `Hajime` |
| File name | `c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a` |
| File type | `elf` |
| First seen | `2026-12-22 04:05:08` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4e0a3987c76230904c7116ec954de74` |
| SHA-1 | `4d58d18244e221db54a834170672db41f7f623f3` |
| SHA-256 | `c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a` |
| SHA3-384 | `41668ab08764c510ef150bf996b086c902004c5b3adc30c23b060c09d66669bc0387c52240c892c6764ceb848ec61f7b` |
| TLSH | `T115F020F85BC45E57D9F821BDD86E43712702C755D55BF797D01440280C03164AF5E6D0` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqRUZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqRUsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_040_c759bc01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a"
    family = "Hajime"
    file_name = "c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a"
    file_type = "elf"
    first_seen = "2026-12-22 04:05:08"
  condition:
    hash.sha256(0, filesize) == "c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a"
}
```

### Sample 41: `5ea1324b98b11a04`

| Field | Value |
|---|---|
| SHA-256 | `5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a` |
| Family label | `njrat` |
| File name | `B5D4D8079EDF8EC2E85C2B3DF8611C97.exe` |
| File type | `exe` |
| First seen | `2026-12-22 03:55:07` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5d4d8079edf8ec2e85c2b3df8611c97` |
| SHA-1 | `d7f51c222a29948bd6e2566d52cfcb58e6261dbd` |
| SHA-256 | `5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a` |
| SHA3-384 | `31fc842ac9322c038fe808311584557b95955c919e07969ba9354e4797519975844f86f87ddad9bae27ce1724ec1b398` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1E7B3125143187973F91E84FA18EFC18139F23E80C692236EBE56526B4E732715DF22DA` |
| SSDEEP | `3072:OfFNBYA0QlvPIbV2XqrKIwsDKSPtzWiEthra5+gPdj:OfHBYA02nIbwXymqj+c` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_041_5ea1324b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a"
    family = "njrat"
    file_name = "B5D4D8079EDF8EC2E85C2B3DF8611C97.exe"
    file_type = "exe"
    first_seen = "2026-12-22 03:55:07"
  condition:
    hash.sha256(0, filesize) == "5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a"
}
```

### Sample 42: `ed8ca9bea0778283`

| Field | Value |
|---|---|
| SHA-256 | `ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14` |
| Family label | `unknown` |
| File name | `ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14` |
| File type | `sh` |
| First seen | `2026-12-22 03:48:07` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `179b5304b6eae6ca80831f288deb5aa7` |
| SHA-1 | `1bec3a4cbfd6d6c92ee9c64c5e7e68a416e0910c` |
| SHA-256 | `ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14` |
| SHA3-384 | `b65b94136c3fd2dee92876f9a89b4f5f3ed6c7a75b9cd3eb5c0d3de262847a6d4ea5f7331aff2e7c64a4cd6d4f7f97e0` |
| TLSH | `T1A7B09290801D2D77446F66579B5A11A698BB008F5E5115A09106A12EA99456A6681388` |
| SSDEEP | `3:TKH4vSVMQ0pBFeE9IkCZF4MLFR2BviAbaAGxdiD36quv:heepBJIkUF4MLFR2ZyddW3Yv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_ed8ca9be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14"
    family = "unknown"
    file_name = "ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14"
    file_type = "sh"
    first_seen = "2026-12-22 03:48:07"
  condition:
    hash.sha256(0, filesize) == "ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14"
}
```

### Sample 43: `38791691fd2b2a68`

| Field | Value |
|---|---|
| SHA-256 | `38791691fd2b2a6848a95a7b4af61d30f63ff2f90d810854159adef463ad62e0` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 03:45:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1506d877b9296a9385dd8b9690841a91` |
| SHA-1 | `be3e42b96ce1f36179387e77abe3d5df4e8a24d7` |
| SHA-256 | `38791691fd2b2a6848a95a7b4af61d30f63ff2f90d810854159adef463ad62e0` |
| SHA3-384 | `94cc0e91481edb3afe4225cb220f1e4b0bd771799736647cf385604b4645320028d062b877c9c0665c14004be6b6eaf9` |
| TLSH | `T12BC59E4BF5B204ACD57AC838834FE073E61478954156762B3FC09B102F7AE669F4DBA2` |
| SSDEEP | `49152:v15H8cg6QHf1Qs6DDh95AGozjAO1qwIU6ix0a0:tmB16vhWTqP++` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_38791691
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38791691fd2b2a6848a95a7b4af61d30f63ff2f90d810854159adef463ad62e0"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 03:45:05"
  condition:
    hash.sha256(0, filesize) == "38791691fd2b2a6848a95a7b4af61d30f63ff2f90d810854159adef463ad62e0"
}
```

### Sample 44: `092409489baa2acf`

| Field | Value |
|---|---|
| SHA-256 | `092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb` |
| Family label | `unknown` |
| File name | `092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb` |
| File type | `elf` |
| First seen | `2026-12-22 03:30:10` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e090ee60dca5a13556de6e9369ad14cb` |
| SHA-1 | `62b8411d3080b4cfac32d71a2ef44994638f556f` |
| SHA-256 | `092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb` |
| SHA3-384 | `78f23ac2db2b08169571f0bd9ef0764752e39a72b272aebbd73297ff310a27ac8d400bf47623af2c0c9a3b5b1101cc4f` |
| TLSH | `T1F6143A1AD99218BCC5BAD1708AAF92333962F88C51303D3F1A89EA753D55E51132EFF1` |
| SSDEEP | `3072:GRdqVJNYuSMN0avQ48hkQYufv9Cbm6A+UfRZ9Mld98q1U9Vc7Lz:GRUVHBNnmoufv92m6ACXvLz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_09240948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
    family = "unknown"
    file_name = "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
    file_type = "elf"
    first_seen = "2026-12-22 03:30:10"
  condition:
    hash.sha256(0, filesize) == "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
}
```

### Sample 45: `77b2bad3ffd22256`

| Field | Value |
|---|---|
| SHA-256 | `77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea` |
| Family label | `Mirai` |
| File name | `77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea` |
| File type | `elf` |
| First seen | `2026-12-22 03:23:53` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `98966f3f495295d99caf96197a302e8c` |
| SHA-1 | `5a900b41280a837c5d395775d50703c21a9db0d6` |
| SHA-256 | `77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea` |
| SHA3-384 | `86fefc611c59753611ea98db2bd28b657974334d8bd656a8cc3ebcd572c04ab238f27e74dfbf580ba3ff0fc0d61a85e3` |
| TLSH | `T1A7257C2AB2B2F17CD00BC03447DBCAA25535F07525322D7B36C5DA353EA6CE12369B66` |
| TELFHASH | `t133d149b15af634b1a6dbcd117312f0b14a7219f665e439e116236dc8efc1f810da682f` |
| SSDEEP | `12288:DjIYzyFCVRWIKNVPbr21YpddH++7NgQPndcNp4YXTPJqz1wzW5kSUaycseZF5HX:D7KCVRQN5br21gNgQPdcNy8PvC5kfeZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_77b2bad3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea"
    family = "Mirai"
    file_name = "77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea"
    file_type = "elf"
    first_seen = "2026-12-22 03:23:53"
  condition:
    hash.sha256(0, filesize) == "77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea"
}
```

### Sample 46: `30556d78063ecc28`

| Field | Value |
|---|---|
| SHA-256 | `30556d78063ecc285ceae35a72370115ef1bf2bca72687ef072a75b54d429f29` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 03:08:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f164c115c4a6ad5a6e93ac95d09e269` |
| SHA-1 | `b2722d88a19c719f6e4cb0cfe3e4a1f705f983c8` |
| SHA-256 | `30556d78063ecc285ceae35a72370115ef1bf2bca72687ef072a75b54d429f29` |
| SHA3-384 | `dedecc40d38fc204d7564dabb2dba3e5102e64e2fb2781deafefd5c35006091eba8fc7e4db32aec080bd1473ca687c05` |
| TLSH | `T163C59E4BF5B204ACD57AC838834FE073E61478954156762B3FC09B102F7AE669F4DBA2` |
| SSDEEP | `49152:v15H8cg6QHf1Qs6DDh95AGozjAO1qwIU6ix0a:tmB16vhWTqP+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_30556d78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30556d78063ecc285ceae35a72370115ef1bf2bca72687ef072a75b54d429f29"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 03:08:03"
  condition:
    hash.sha256(0, filesize) == "30556d78063ecc285ceae35a72370115ef1bf2bca72687ef072a75b54d429f29"
}
```

### Sample 47: `0126be37316ab150`

| Field | Value |
|---|---|
| SHA-256 | `0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77` |
| Family label | `WannaCry` |
| File name | `0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77` |
| File type | `dll` |
| First seen | `2026-12-22 03:05:47` |
| Reporter | `zam89` |
| Tags | `dll, honeypot, trojan.wannawannacry, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f91891109bd146fa2de76a8dce7d565` |
| SHA-1 | `1855171de79cb13ba76f1b097bc9649aa6671b3d` |
| SHA-256 | `0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77` |
| SHA3-384 | `c034dca3daa5d06860605f0c6d89c391b5afcfc0a518416543199c14142fa3ca26a4be147e704616966195a962b75a08` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T1D336339971BC91FCD20519B444ABCA23B3B27C6A12FE5A0F9B4089761D13B56FB90B43` |
| SSDEEP | `49152:RnsEMSPbcBVQej/tINRq+TSqTdX1HkQo6SAARdhnv:1fPoBhztaRqcSUDk36SAEdhv` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_047_0126be37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77"
    family = "WannaCry"
    file_name = "0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77"
    file_type = "dll"
    first_seen = "2026-12-22 03:05:47"
  condition:
    hash.sha256(0, filesize) == "0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77"
}
```

### Sample 48: `6eca167ef989c146`

| Field | Value |
|---|---|
| SHA-256 | `6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1` |
| Family label | `Hajime` |
| File name | `6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1` |
| File type | `elf` |
| First seen | `2026-12-22 03:00:08` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `26115b147722dab01b11ca4a620fa549` |
| SHA-1 | `e2d0a5357c14280c53842c090663ab56054ef740` |
| SHA-256 | `6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1` |
| SHA3-384 | `a5d6dd39616f21d16442115026c9c9077ea02c2f8e40e5e9a3e74c9ffb89749cae6cce7316a78eb8a566bbde7c7805fa` |
| TLSH | `T191F020F85BC49F57D9F431BDD86D43712702C755D55BF7A7D01440680C031A8AF5E690` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glq8lSZqDQKIqGgZsIvhP:BLey5AxQPiemc/Tq8ssQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_048_6eca167e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1"
    family = "Hajime"
    file_name = "6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1"
    file_type = "elf"
    first_seen = "2026-12-22 03:00:08"
  condition:
    hash.sha256(0, filesize) == "6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1"
}
```

### Sample 49: `74853de22684b68f`

| Field | Value |
|---|---|
| SHA-256 | `74853de22684b68f72d40596749756e6fdcc637452d4efaec7b89329d888b207` |
| Family label | `Foxveil` |
| File name | `macho_74853de22684.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:30:03` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2077777151864bdcf48701ece9044ca7` |
| SHA-1 | `a1c002abdac823b5ce8d46503a6c22df925b50ab` |
| SHA-256 | `74853de22684b68f72d40596749756e6fdcc637452d4efaec7b89329d888b207` |
| SHA3-384 | `43affb020607f106868f55c72ed47f9d525981c260b4cf41a76e4fcc278dc7664f6f7b8dadc40a0504f41b7d449720dc` |
| TLSH | `T1121612505F7A2563DCC011738C3A1F4514A0A7E8BED8F3FEA125C34B69796A376B7222` |
| SSDEEP | `49152:jYkDBvse/1Uf9V9wBIjMbM7CagZh8AD2Ut4XUUidbVXXpQFvDmqBRwLJF/8jun8x:jPfhVhXZQL9` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_049_74853de2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74853de22684b68f72d40596749756e6fdcc637452d4efaec7b89329d888b207"
    family = "Foxveil"
    file_name = "macho_74853de22684.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:30:03"
  condition:
    hash.sha256(0, filesize) == "74853de22684b68f72d40596749756e6fdcc637452d4efaec7b89329d888b207"
}
```

### Sample 50: `33390d038a90aed7`

| Field | Value |
|---|---|
| SHA-256 | `33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7` |
| Family label | `Foxveil` |
| File name | `macho_33390d038a90.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:28:49` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cbe935749b6b64ca9938bd2abd9752f0` |
| SHA-1 | `8c91455c8d647b24479a17ac8fe72c1611ae86da` |
| SHA-256 | `33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7` |
| SHA3-384 | `d66dff27f970dd73bcbf25b2dfe84148b16feaee01f8cbaa90420041d8ab9f5f93201a10ba961b77f41a6ac976f33889` |
| TLSH | `T1AF16126413763136D09105329C351BD967803AF64A1CBAF75A7CA73178336D3EAB2B3A` |
| SSDEEP | `49152:n9BEyiH2hKtObefNK2nCM3sxDqjgMUK7TPuwGEHEX+XIbev7ykvK07qP:9Bnlt` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_050_33390d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7"
    family = "Foxveil"
    file_name = "macho_33390d038a90.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:28:49"
  condition:
    hash.sha256(0, filesize) == "33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7"
}
```

### Sample 51: `369c9896d6a30046`

| Field | Value |
|---|---|
| SHA-256 | `369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314` |
| Family label | `Foxveil` |
| File name | `macho_369c9896d6a3.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:27:34` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1c6fbc485b1f99df7864406d55978b19` |
| SHA-1 | `0efbd45b888b6197422d970935dc6410e8d88872` |
| SHA-256 | `369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314` |
| SHA3-384 | `5af75bf502cba2c14fc61f9b732701922ca2e4aa042468a22fbc283b9d4565060f706221978fafd0d05ab66ff30758b1` |
| TLSH | `T121161210A3672EB2ED8200776C1E0F8567116AB05D08FDFB162CD7613937AD26AD36BD` |
| SSDEEP | `49152:L21+vqq6A/OBaEzcyKp9211ok3lQM6ffGb+ykXOAAg1O/YMjW4Q3Zwz1A:LK3S` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_051_369c9896
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314"
    family = "Foxveil"
    file_name = "macho_369c9896d6a3.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:27:34"
  condition:
    hash.sha256(0, filesize) == "369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314"
}
```

### Sample 52: `f76b48ea57bff40c`

| Field | Value |
|---|---|
| SHA-256 | `f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900` |
| Family label | `Foxveil` |
| File name | `macho_f76b48ea57bf.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:26:20` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a305351b671a7bcc2e9533da98cde2be` |
| SHA-1 | `d0827f812f60a0e8fcca4cb6b589186f5584294d` |
| SHA-256 | `f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900` |
| SHA3-384 | `6b55f0edd52ffee305454af6a76d19ee02d1d8650c791f0dbbc565e991e72556b1a33bdfb3c68bfed24bc5afa4043a98` |
| TLSH | `T1583623109337266AD98555F2AC245F936DA26D804C08BFFE1771C7762D32733BAAB132` |
| SSDEEP | `49152:eSMaO1hSETjxRvlfZ+sFh0skFDaar4DPH5Pxhi9kiNJip0aQ99KETjpjPZJZ+yFi:JaDr5PfAqaE` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_052_f76b48ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900"
    family = "Foxveil"
    file_name = "macho_f76b48ea57bf.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:26:20"
  condition:
    hash.sha256(0, filesize) == "f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900"
}
```

### Sample 53: `1360f21c13defb6a`

| Field | Value |
|---|---|
| SHA-256 | `1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696` |
| Family label | `Foxveil` |
| File name | `macho_1360f21c13de.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:25:05` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27a23de3efd9b5ab69af536c7f73dce3` |
| SHA-1 | `47ab4f7b0e4fb959579070643a16e39c96cb281d` |
| SHA-256 | `1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696` |
| SHA3-384 | `71e0957dadf1e669a42751f88c679fad680bff8f0705a3c4f5abdbe99bfbbb4733a523982be53a747bacd531a06ba1b1` |
| TLSH | `T10306123826E62367E5805672BC150FDE24589BF1540DF9F78B1AC7A12C3A6E3A493373` |
| SSDEEP | `49152:Makm8m3yRRZ83oCtSqh/bTLHQbgJYFbGTq/8Li5B50dS0NKChjFTLjQT6J5:NkaSHo` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_053_1360f21c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696"
    family = "Foxveil"
    file_name = "macho_1360f21c13de.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:25:05"
  condition:
    hash.sha256(0, filesize) == "1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696"
}
```

### Sample 54: `7f924bc61a335e8b`

| Field | Value |
|---|---|
| SHA-256 | `7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9` |
| Family label | `Foxveil` |
| File name | `macho_7f924bc61a33.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:23:50` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `010b6f773f67ed58785092c2a0e9f027` |
| SHA-1 | `5346cba2bc6231dbb0cfa0f54b1ddb956407393f` |
| SHA-256 | `7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9` |
| SHA3-384 | `3ab023b89aae221b0e5cbbb704ddb258e072497992b524072d826ac29f3a0e5b25c8ab92948a80c5c3314d5cb4c9eb2d` |
| TLSH | `T146061200CFAE5062D9454033EDDE8F064BB421E0CD88DDD6632A559A9E3E3D3779B1AB` |
| SSDEEP | `49152:uyiogdUXiKE82XFU59tSeJxcIHzeV1HhxnvqCEjsTyCutnot4kpBVy2SWaOSMmNo:3yr` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_054_7f924bc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9"
    family = "Foxveil"
    file_name = "macho_7f924bc61a33.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:23:50"
  condition:
    hash.sha256(0, filesize) == "7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9"
}
```

### Sample 55: `445cf4157b6aea86`

| Field | Value |
|---|---|
| SHA-256 | `445cf4157b6aea8618ef93b449f0821c3b24732973f26c915c86026782988ee3` |
| Family label | `unknown` |
| File name | `mips_legacy` |
| File type | `elf` |
| First seen | `2026-12-22 02:22:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81c211cfaf200db674e6af6ed2e7658c` |
| SHA-1 | `6775a1540f12424fedbe7d88738f5e567f5f9e41` |
| SHA-256 | `445cf4157b6aea8618ef93b449f0821c3b24732973f26c915c86026782988ee3` |
| SHA3-384 | `7c29d461e1416cfd8f799d4e9df861495a3e074164f35af921e7912e38d2bed672b84f42435184a3ee0edfc7fd12c126` |
| TLSH | `T116C30B467710EFE2C35DC13009B3CA569BE626922AD25459F36DDE0C6E34349AC2FEE4` |
| TELFHASH | `t1c9d012b3187823b4c045ec9c40ccfa141d7159d772a13e2fcd4148a54721fc51d42d2d` |
| SSDEEP | `3072:DJfCsaIL0lo7uBhodiOBnGWWHyeUffWIKFjO6wu:9PaIh+in6SeQxEO6l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_445cf415
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "445cf4157b6aea8618ef93b449f0821c3b24732973f26c915c86026782988ee3"
    family = "unknown"
    file_name = "mips_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:22:03"
  condition:
    hash.sha256(0, filesize) == "445cf4157b6aea8618ef93b449f0821c3b24732973f26c915c86026782988ee3"
}
```

### Sample 56: `e07698ca75f68f3a`

| Field | Value |
|---|---|
| SHA-256 | `e07698ca75f68f3a015d23708fbf5b93b1f213adde08d5502723f58bf0ce6033` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 02:21:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `86c3d3afd08b5cc84eea90fd8fe212d2` |
| SHA-1 | `fc502104c63f84489b0eea1b54a6606a1dc532e6` |
| SHA-256 | `e07698ca75f68f3a015d23708fbf5b93b1f213adde08d5502723f58bf0ce6033` |
| SHA3-384 | `d04bfd2d3534f5f3e012500d9eca35f266ff9c5c3bd50b348958aa4007b5bc9a0f07a8f67fa9a186a02d9480ece878fe` |
| TLSH | `T199556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSC:SDjxB4m5n8XlaPWi+d+a4TjxQP4I` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_056_e07698ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e07698ca75f68f3a015d23708fbf5b93b1f213adde08d5502723f58bf0ce6033"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:21:04"
  condition:
    hash.sha256(0, filesize) == "e07698ca75f68f3a015d23708fbf5b93b1f213adde08d5502723f58bf0ce6033"
}
```

### Sample 57: `b9e1df0fb014affc`

| Field | Value |
|---|---|
| SHA-256 | `b9e1df0fb014affc2e77c45722c277b0154f0abf11c141c97e6f7da5c24b8dfd` |
| Family label | `unknown` |
| File name | `x64_legacy` |
| File type | `elf` |
| First seen | `2026-12-22 02:18:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4333db1325e082795b53cd8d7f34a1d0` |
| SHA-1 | `fcd7c060cd1a2d0238d894ff77190ed86904d825` |
| SHA-256 | `b9e1df0fb014affc2e77c45722c277b0154f0abf11c141c97e6f7da5c24b8dfd` |
| SHA3-384 | `d8877de3d3be8185b1f4ba68b15c206cbe593a884aaf9770caaa7d717e0d31c139e97d604b0cb783cd069fa64a9112f3` |
| TLSH | `T1A2636B47B58294FDC09BC170879FD527EE32BC5922247A6B6385BE712E3AE203B0D751` |
| TELFHASH | `t1533147b1152c38a0f2e7f6667706d0656d380e6144d170ede7f278f5ce627901e62432` |
| SSDEEP | `768:foD87kcOHunEP2NOmDXqeItLawBetGMnsDSeBqWJrtXgGAHy5alWIU6HzEr:fyJxnmGeIJbegjD/XgGYyYHor` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_b9e1df0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9e1df0fb014affc2e77c45722c277b0154f0abf11c141c97e6f7da5c24b8dfd"
    family = "unknown"
    file_name = "x64_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:18:04"
  condition:
    hash.sha256(0, filesize) == "b9e1df0fb014affc2e77c45722c277b0154f0abf11c141c97e6f7da5c24b8dfd"
}
```

### Sample 58: `b3486b8d22426fd7`

| Field | Value |
|---|---|
| SHA-256 | `b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67` |
| Family label | `Foxveil` |
| File name | `macho_b3486b8d2242.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:17:13` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6069e39fd1ee8ffc9a1a5ea6b526fb07` |
| SHA-1 | `ecd88c80c418f788fd4109345d2246b689d5a20f` |
| SHA-256 | `b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67` |
| SHA3-384 | `f99d02fa8af13bf14f513b52692d05e0c807ecd4ea63b7502a7d1c5e0111d838d8b1b6e6e53e00a75eff633886263db0` |
| TLSH | `T19B2623309267A57CD000463969190BD4296096F1990EFAEF6B71E7B2BC37AC3D2D6337` |
| SSDEEP | `49152:MxKCpqB2y0DHmCjTMBvyeTRwwDkL9S7wzfYE7ZK0kxJOI5BkV/yO/NAcVUb9oFw+:i3pqa` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_058_b3486b8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67"
    family = "Foxveil"
    file_name = "macho_b3486b8d2242.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:17:13"
  condition:
    hash.sha256(0, filesize) == "b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67"
}
```

### Sample 59: `0cd7b249e1843f1a`

| Field | Value |
|---|---|
| SHA-256 | `0cd7b249e1843f1a7a9503d49a836bc460ae98f7adb257fdecf1eadcffb790bb` |
| Family label | `unknown` |
| File name | `nomp` |
| File type | `sh` |
| First seen | `2026-12-22 02:17:07` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `130fcf5d330d06684f6ea0e37579c73e` |
| SHA-1 | `997ed977b738405fea7ba857eada5016e26f1a56` |
| SHA-256 | `0cd7b249e1843f1a7a9503d49a836bc460ae98f7adb257fdecf1eadcffb790bb` |
| SHA3-384 | `99d5fea27987167a9b781da69640bd1fd09185e90dff0d1941e18a0603345501855f3ad0dbb37f974124cbe48ed6321a` |
| TLSH | `T1626136B3FDA88CB674CC403C668F669664420D3B48293D69708BF4B47E7C0A8B569B71` |
| SSDEEP | `48:qhtx9SrtXnxeVTqlXsGiOghtiKspvIJPeP6MAyflaVWeIUH4dy/WcifBMMmH2UZE:mgxeVTqlXsGEZ8RnfZSsy/WcifXUZSM8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_0cd7b249
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0cd7b249e1843f1a7a9503d49a836bc460ae98f7adb257fdecf1eadcffb790bb"
    family = "unknown"
    file_name = "nomp"
    file_type = "sh"
    first_seen = "2026-12-22 02:17:07"
  condition:
    hash.sha256(0, filesize) == "0cd7b249e1843f1a7a9503d49a836bc460ae98f7adb257fdecf1eadcffb790bb"
}
```

### Sample 60: `713bb6e5e294550c`

| Field | Value |
|---|---|
| SHA-256 | `713bb6e5e294550c87f0b2220758bac458c67422ff248dc432eb74a0f4fe9772` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 02:17:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2691ae2cc528331ad66c6cb0b5d59dea` |
| SHA-1 | `e54583d95ae56f924cad02308366077df93b64d5` |
| SHA-256 | `713bb6e5e294550c87f0b2220758bac458c67422ff248dc432eb74a0f4fe9772` |
| SHA3-384 | `df42e356c1c952c05c6a171166f6b4f37aa0be6705044f27aba207e63e5adb6c7df7d6f8988b8248a5126e2793643db5` |
| TLSH | `T196556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS1:SDjxB4m5n8XlaPWi+d+a4TjxQP4L` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_060_713bb6e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "713bb6e5e294550c87f0b2220758bac458c67422ff248dc432eb74a0f4fe9772"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:17:04"
  condition:
    hash.sha256(0, filesize) == "713bb6e5e294550c87f0b2220758bac458c67422ff248dc432eb74a0f4fe9772"
}
```

### Sample 61: `2d6422bbb04d8334`

| Field | Value |
|---|---|
| SHA-256 | `2d6422bbb04d8334eb958dfb1467e39428594a8cf2ca9a4aa57a202d1d4b984d` |
| Family label | `unknown` |
| File name | `multi` |
| File type | `sh` |
| First seen | `2026-12-22 02:16:06` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5c7d0b20eae4bd2f1925d4b2f6e453f` |
| SHA-1 | `25a74b306e4fc8c435b9badfc5e1c6977919860f` |
| SHA-256 | `2d6422bbb04d8334eb958dfb1467e39428594a8cf2ca9a4aa57a202d1d4b984d` |
| SHA3-384 | `1444af2b0ddab0465e80d38c36228610a05be02c8f7cb3802733993c538520d192fb59f8da5223096d5929c29064e92c` |
| TLSH | `T12F01BDF3E838C0B2F58D4C3DB5CC79949C870E2F54367E282A8658622DAC448B896360` |
| SSDEEP | `12:5ugUXOFgIzlFyUiFQwF+htZtbFOaVEZhRnuwffpHgkgpFnOZdUA:5ugOFU6QwFmHbFOawFffpHfac` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_2d6422bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d6422bbb04d8334eb958dfb1467e39428594a8cf2ca9a4aa57a202d1d4b984d"
    family = "unknown"
    file_name = "multi"
    file_type = "sh"
    first_seen = "2026-12-22 02:16:06"
  condition:
    hash.sha256(0, filesize) == "2d6422bbb04d8334eb958dfb1467e39428594a8cf2ca9a4aa57a202d1d4b984d"
}
```

### Sample 62: `3dcfda2e8d75416b`

| Field | Value |
|---|---|
| SHA-256 | `3dcfda2e8d75416bc03e65619e2285f1b8a7e58da986ee98751fc12fa6bae570` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 02:16:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc8c63becd30f27fe3d425eebd7999aa` |
| SHA-1 | `e6195123fe999af955023f9ffa17a3ce8bea0c0a` |
| SHA-256 | `3dcfda2e8d75416bc03e65619e2285f1b8a7e58da986ee98751fc12fa6bae570` |
| SHA3-384 | `c557ff6604d1e32d92727f39c06c5a3bf6e392a2dcf175d2b0b529ccc309ba35ef744f4a24c1ccfe0ebf78433449e2a9` |
| TLSH | `T1E4556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSJ:SDjxB4m5n8XlaPWi+d+a4TjxQP4X` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_062_3dcfda2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3dcfda2e8d75416bc03e65619e2285f1b8a7e58da986ee98751fc12fa6bae570"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:16:04"
  condition:
    hash.sha256(0, filesize) == "3dcfda2e8d75416bc03e65619e2285f1b8a7e58da986ee98751fc12fa6bae570"
}
```

### Sample 63: `bd9fee220d67dd83`

| Field | Value |
|---|---|
| SHA-256 | `bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230` |
| Family label | `njrat` |
| File name | `069a474c8bbe0d677a8ec24fd822082b.exe` |
| File type | `exe` |
| First seen | `2026-12-22 02:15:13` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `069a474c8bbe0d677a8ec24fd822082b` |
| SHA-1 | `b357a77f3e0f491771076072dc8bf2167a616a32` |
| SHA-256 | `bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230` |
| SHA3-384 | `c8c00d9618530cf44f9b5d0697d95a1c2819898f93b82ebbfc92a460c6be8f694ef51897a8dbcbbdef259ead343e2e45` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T19AE2294DB7688229C2ED1A780CF2532087B1F68FC961DF4B5CD9108E6E63AD45612BFD` |
| SSDEEP | `768:l6JUqvpJkBXXvgMQTmKKirKWQuHqn2cpJklWwuHqq:l6JUrBnf8ZH7tY5H` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_063_bd9fee22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230"
    family = "njrat"
    file_name = "069a474c8bbe0d677a8ec24fd822082b.exe"
    file_type = "exe"
    first_seen = "2026-12-22 02:15:13"
  condition:
    hash.sha256(0, filesize) == "bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230"
}
```

### Sample 64: `cf8de92e1441d542`

| Field | Value |
|---|---|
| SHA-256 | `cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353` |
| Family label | `njrat` |
| File name | `0B67271E0A184A7985E6343FF205A4C5.exe` |
| File type | `exe` |
| First seen | `2026-12-22 02:15:08` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b67271e0a184a7985e6343ff205a4c5` |
| SHA-1 | `b355365548f917414b24888fe38b55800c6d4e50` |
| SHA-256 | `cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353` |
| SHA3-384 | `766d3816ca891e5dae14f40985280155ece236c61346bcbe7360e2ce3c279368f39b87c0b8e1d5461b75d4590bf89f33` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1FC23D1311BE841E6CADD0B7108B2379B0375F24ADFA63FBBB4A6516F9D030581B85B61` |
| SSDEEP | `768:WpLFxX7UriHiGFwbKC06YF0fM4RAOaSyjI/hM9nQUWzk7E6ush91+hfZ:ILF97UYw+96YFGMKOk/h4nJWh6b91c` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_064_cf8de92e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353"
    family = "njrat"
    file_name = "0B67271E0A184A7985E6343FF205A4C5.exe"
    file_type = "exe"
    first_seen = "2026-12-22 02:15:08"
  condition:
    hash.sha256(0, filesize) == "cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353"
}
```

### Sample 65: `8f6c15540f8ebbd5`

| Field | Value |
|---|---|
| SHA-256 | `8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283` |
| Family label | `Foxveil` |
| File name | `macho_8f6c15540f8e.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:13:42` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1cde2d84de6e45d604c80b72933fa63e` |
| SHA-1 | `1d97512c407e2e2495e95fcd6ba2ca117cd2f8f3` |
| SHA-256 | `8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283` |
| SHA3-384 | `279be688607aaf5702b0676b3578696c760c37ce70d373d899901bcb81f1be489350f63a448966e5060adab3d58b98a3` |
| TLSH | `T13C061230126790B6D9B107316C0C0FD524A062FD5A4CBBFA1B35D7A6783E6AB65A3337` |
| SSDEEP | `49152:dWlxpidrelg3pxOi+QG/6xeGCfXIgxYkcHuqlqHrFOaswIhazGuSDO:dUxkdwq8` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_065_8f6c1554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283"
    family = "Foxveil"
    file_name = "macho_8f6c15540f8e.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:13:42"
  condition:
    hash.sha256(0, filesize) == "8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283"
}
```

### Sample 66: `0381f350da169612`

| Field | Value |
|---|---|
| SHA-256 | `0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48` |
| Family label | `Mirai` |
| File name | `.Smips` |
| File type | `elf` |
| First seen | `2026-12-22 02:13:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be1d93cb6c511b42b0674788f8c5173d` |
| SHA-1 | `d08b2f33808c734b5981ec2ab16420fd64f02389` |
| SHA-256 | `0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48` |
| SHA3-384 | `5598184253422df8670405cace954a7d77daeb52af14e4267df75d2d82fc84cb4f2e7bddb889a34698598017caa75224` |
| TLSH | `T1FE832B0B7712CF91D359DA3007B386A766B522A227D28446F36CEE513F6134CA81FF99` |
| TELFHASH | `t1b3d012300838037482c8cc5d49ecea4420b0a0e7b3642c2fce90c6a0c729e998c01d2c` |
| SSDEEP | `1536:1n3Z67L31QyZS3LzjHM+h7eyQHCNCDnrvRdLOqzbo69KhNWiMbT46:1nJmFQySLzD/h/sfDnrvRdTc1TMbt` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_0381f350
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48"
    family = "Mirai"
    file_name = ".Smips"
    file_type = "elf"
    first_seen = "2026-12-22 02:13:09"
  condition:
    hash.sha256(0, filesize) == "0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48"
}
```

### Sample 67: `34bf4942a1b264ff`

| Field | Value |
|---|---|
| SHA-256 | `34bf4942a1b264ff321214e1508c6aa97bc5758fad9f7f03967fc295132a1748` |
| Family label | `Ngioweb` |
| File name | `arm5_legacy` |
| File type | `elf` |
| First seen | `2026-12-22 02:13:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Ngioweb` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b0c9ae1282df324d25b7fba7346b0a2f` |
| SHA-1 | `0f8159771cb905890787ed092577fa6f0fa06e32` |
| SHA-256 | `34bf4942a1b264ff321214e1508c6aa97bc5758fad9f7f03967fc295132a1748` |
| SHA3-384 | `188904ec01686232c9f210cfa3ce453f08a0a08f384fea83d7d3596235cc9327bc05a95954a04785e00f305bf04fdc2c` |
| TLSH | `T1B08309A9F850DF21C6D0267BFA4E524C73130B78D2DA3205CD14AF3567EB95B4E3AA06` |
| TELFHASH | `t17cf02b56ef7416dc57e085a5894b9133897135d81b2375c08f0e176f0d6eeb434ad833` |
| SSDEEP | `1536:zTHerURiSua0O+ftj3UVgzI5OtJuWNsSreF6HEF6Cv8bMIKBzE4CW9ejv29dIrk:zbhfaXlj5SWNsv6HObv8u9CW9eje9G` |

#### Technical Assessment

- The sample is tracked as `Ngioweb` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Ngioweb_067_34bf4942
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34bf4942a1b264ff321214e1508c6aa97bc5758fad9f7f03967fc295132a1748"
    family = "Ngioweb"
    file_name = "arm5_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:13:07"
  condition:
    hash.sha256(0, filesize) == "34bf4942a1b264ff321214e1508c6aa97bc5758fad9f7f03967fc295132a1748"
}
```

### Sample 68: `73779e0b4f9b3d4d`

| Field | Value |
|---|---|
| SHA-256 | `73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033` |
| Family label | `Mirai` |
| File name | `spc` |
| File type | `elf` |
| First seen | `2026-12-22 02:13:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89be6694942efa1a18eef439915bbe83` |
| SHA-1 | `f73eb4ac8dcaa70c65a6c9d77975d5d5663a8189` |
| SHA-256 | `73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033` |
| SHA3-384 | `63b9a53faeaf3754f42c383d72456a4462a04205bca596a83d258a5be0871263903e50bc1e406b343d43da39a1bf377f` |
| TLSH | `T1D6C35C2279761D2BC4C479B622F34331F6F6578620BC860E7DA20E8DEF6561032577BA` |
| SSDEEP | `1536:oFHrPKaWf9aUb0vBoUx8hucnT7k8uuKQWDwEM1uqq+wYt9UwNWj52a4QNItiKFve:MhWsUb0t8pnkgWitIwN+BDKFve` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_73779e0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-22 02:13:04"
  condition:
    hash.sha256(0, filesize) == "73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033"
}
```

### Sample 69: `171c5d13c0cd2dfc`

| Field | Value |
|---|---|
| SHA-256 | `171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056` |
| Family label | `Mirai` |
| File name | `zersh4` |
| File type | `elf` |
| First seen | `2026-12-22 02:12:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d41f2258183dd53221abf237c4e6896` |
| SHA-1 | `30a387df0eefd5394b62a1102634aa16b44aec7e` |
| SHA-256 | `171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056` |
| SHA3-384 | `a9dc10d67ae9342b8e13edc1346d04605077c9c2e328b3a7f750700005e7404333b56abf5812221e3a9d2675602e910c` |
| TLSH | `T17CB3AF63D9690E49E02967B0F0F1DF795B23946081472EF668E6C67A90C3FC8F5097B8` |
| SSDEEP | `3072:D6Pgg5Cu5aswtCyq4uOr8XOTr4z8VnEmI9:qhBwteO3TM8nC9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_171c5d13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-22 02:12:04"
  condition:
    hash.sha256(0, filesize) == "171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056"
}
```

### Sample 70: `ed127aa3b1d26e22`

| Field | Value |
|---|---|
| SHA-256 | `ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe` |
| Family label | `unknown` |
| File name | `ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe.bin` |
| File type | `elf` |
| First seen | `2026-12-22 02:11:27` |
| Reporter | `ccups101` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e29d3740826ab84baec500da721be82` |
| SHA-1 | `4693088f539a0a877226d5752e6a401c13fc5b41` |
| SHA-256 | `ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe` |
| SHA3-384 | `b3a6c2b2388e42581c96cdddbe54c87132eff364f6f71bdbb2533cb80c0352e351e0957fced952aa8be1cc60be5c60b6` |
| TLSH | `T1F1E5B054694D6C2BE7C7F4FDCD4C4CE1B02E39B01125D0BA3822458DE646BE68B7AB72` |
| SSDEEP | `49152:TdbEyZ47K4laULAU4tdTBlWvvNjfMq5E0MA0t7h7z:CY47K4laULAU4b+vVjfMLA0tF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_ed127aa3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe"
    family = "unknown"
    file_name = "ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe.bin"
    file_type = "elf"
    first_seen = "2026-12-22 02:11:27"
  condition:
    hash.sha256(0, filesize) == "ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe"
}
```

### Sample 71: `ce3f22005cbd3e4a`

| Field | Value |
|---|---|
| SHA-256 | `ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea` |
| Family label | `Foxveil` |
| File name | `macho_ce3f22005cbd.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:10:20` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `038ccf4fa877f3d48eb331e72104974e` |
| SHA-1 | `9361f835ce96326253930339007a384a72a465d5` |
| SHA-256 | `ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea` |
| SHA3-384 | `462f130bdbfce91548ad71583512ba2c3948437c1b0c6552f2a01885f847110bb426fe091737f075caedba771639eb14` |
| TLSH | `T1C42602508B5F50A6E95620339CEA0F5540B42D80CA0CEEE513E6A765DF3B293B6634FF` |
| SSDEEP | `49152:SwQv31mKXVTwoAErE5r/hXqbOB+yRnyUiXFDyQgC765V/HBN:DQv3lbq` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_071_ce3f2200
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea"
    family = "Foxveil"
    file_name = "macho_ce3f22005cbd.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:10:20"
  condition:
    hash.sha256(0, filesize) == "ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea"
}
```

### Sample 72: `a552c790a9be8795`

| Field | Value |
|---|---|
| SHA-256 | `a552c790a9be879539ec680f4439685f1eeeacd060e029a6429039d11b0c3843` |
| Family label | `unknown` |
| File name | `xid` |
| File type | `sh` |
| First seen | `2026-12-22 02:09:14` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d2ccf5cd8fa4317445fe55c99754ecd` |
| SHA-1 | `61381b715f4fafb6e843c5c67e832a5990065471` |
| SHA-256 | `a552c790a9be879539ec680f4439685f1eeeacd060e029a6429039d11b0c3843` |
| SHA3-384 | `75c4eafe5d643327c8743c593dd771b41cfc39e37292eae3af79a8ba03dafccc3ac4c10a9c56c7fbb526c91e38fa2084` |
| TLSH | `T1296127A3FDA48CB674CC403C668F669664420D3B48297D6970CBF4B47E7C1A8B569B70` |
| SSDEEP | `96:TggxeVTqlnZGEZ8RnfZSsy/WcifXUZSM8:PxeVTqlZHTWMP8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_a552c790
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a552c790a9be879539ec680f4439685f1eeeacd060e029a6429039d11b0c3843"
    family = "unknown"
    file_name = "xid"
    file_type = "sh"
    first_seen = "2026-12-22 02:09:14"
  condition:
    hash.sha256(0, filesize) == "a552c790a9be879539ec680f4439685f1eeeacd060e029a6429039d11b0c3843"
}
```

### Sample 73: `0e75c175c377668f`

| Field | Value |
|---|---|
| SHA-256 | `0e75c175c377668f89747aace5ed4cc9678e7278c199d472ee309d20b2a67ca2` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 02:09:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b636d09ab4a7c47515f4bc89d81f045b` |
| SHA-1 | `19fc8c06314ea5f7777f3218aa63b5ca9fa86f3a` |
| SHA-256 | `0e75c175c377668f89747aace5ed4cc9678e7278c199d472ee309d20b2a67ca2` |
| SHA3-384 | `98eff9998cd5d6fa1442c3d8dd9f1d36ae1c67a6c8a7f6770b5bece66a4fcca56fd6d5ccd4d1f9103f62335a078c6fa7` |
| TLSH | `T1B0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSf:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_073_0e75c175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e75c175c377668f89747aace5ed4cc9678e7278c199d472ee309d20b2a67ca2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:11"
  condition:
    hash.sha256(0, filesize) == "0e75c175c377668f89747aace5ed4cc9678e7278c199d472ee309d20b2a67ca2"
}
```

### Sample 74: `eeba0c39363700c2`

| Field | Value |
|---|---|
| SHA-256 | `eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-22 02:09:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54b05b0a3e43a0ddae1fb74c70f0d457` |
| SHA-1 | `d0a1fdb3d35cc706647d891d4f2747ebdf59fca9` |
| SHA-256 | `eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665` |
| SHA3-384 | `aa67efd7e402af735234afd0b200ee0f37c05a0c63135200562dbb155e1245ef263ddaf11f2bfa5a1955144c70052c59` |
| TLSH | `T140C36BE6F800DE7EF84EE77B85530606B271A3A1568317356253BD27FD362944833E8A` |
| SSDEEP | `3072:Yoh6xxfZ9luYiQVQdgb6b24ek3ta9xtF/RKlYLI:b6xfZ9luYiq4gCbtaztClYLI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_eeba0c39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:08"
  condition:
    hash.sha256(0, filesize) == "eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665"
}
```

### Sample 75: `ef7e91533c7d6b7c`

| Field | Value |
|---|---|
| SHA-256 | `ef7e91533c7d6b7cd61109581d35f73dc37326a3d8bca761d843ba39e51cdd4b` |
| Family label | `Mirai` |
| File name | `nklm68k` |
| File type | `elf` |
| First seen | `2026-12-22 02:09:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3cb79cd4606471917cae9f536b64488` |
| SHA-1 | `4888d70327de6dc9298ba386204383478b7d546d` |
| SHA-256 | `ef7e91533c7d6b7cd61109581d35f73dc37326a3d8bca761d843ba39e51cdd4b` |
| SHA3-384 | `6347e5ee8d5853d7ce7327ed62d54cce0ceeaeba373a324a6b88736b1febbd1e8a78c3e9111bcb2abd5ea665f6e8e1c4` |
| TLSH | `T194C37CE6F401DE7EF80ED77B40530609B274A3B456832B36B2537967F9361984837E8A` |
| SSDEEP | `3072:zYW+3ARAP2fN+8YYijRd1VZby7+nGDrehRyQSRU2P0p:bRAP2fN+8YYijf1HGDrIRoUA0p` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_ef7e9153
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef7e91533c7d6b7cd61109581d35f73dc37326a3d8bca761d843ba39e51cdd4b"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:05"
  condition:
    hash.sha256(0, filesize) == "ef7e91533c7d6b7cd61109581d35f73dc37326a3d8bca761d843ba39e51cdd4b"
}
```

### Sample 76: `b20c4db867dbbbd9`

| Field | Value |
|---|---|
| SHA-256 | `b20c4db867dbbbd961247989b167c5b2cdeb62d4dc9dfb808e5fce7247b2eea6` |
| Family label | `unknown` |
| File name | `mips64el_legacy` |
| File type | `elf` |
| First seen | `2026-12-22 02:09:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a14f97bc230ff5c195fc1e0e35d3e1d` |
| SHA-1 | `077e397c7c6e1616be27d2c908ade6722f8eed7c` |
| SHA-256 | `b20c4db867dbbbd961247989b167c5b2cdeb62d4dc9dfb808e5fce7247b2eea6` |
| SHA3-384 | `b546633763cc4c64b0bc861efec4bfc0dd1ca023bedb973d6f2fb9b3e734436a9ff26a784f73bae3085c819455e24f9a` |
| TLSH | `T15BC33C92FE499EA7D09E4B34886ED24B03D518D763A1825F72AC3F5E6D3F34287815C8` |
| SSDEEP | `1536:tAPydgIV7EXCAXHBbFzvzDgvn9RdNmpnSg01OFa5lzzSti01QR6VSRUGgBMO7jHU:OabEyqZURHmptuKs+VSR6MOfmt/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_b20c4db8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b20c4db867dbbbd961247989b167c5b2cdeb62d4dc9dfb808e5fce7247b2eea6"
    family = "unknown"
    file_name = "mips64el_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:03"
  condition:
    hash.sha256(0, filesize) == "b20c4db867dbbbd961247989b167c5b2cdeb62d4dc9dfb808e5fce7247b2eea6"
}
```

### Sample 77: `6644dc87434299bb`

| Field | Value |
|---|---|
| SHA-256 | `6644dc87434299bb5967abe1b3c3e49e5a15e1a4ad63f7b7a3d2876b26fbf187` |
| Family label | `unknown` |
| File name | `z` |
| File type | `sh` |
| First seen | `2026-12-22 02:07:04` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aeca3dd8f31addb2d3bf19ff82000069` |
| SHA-1 | `7e9741ac8a8704dbb6de018ef41d23fa8603cf77` |
| SHA-256 | `6644dc87434299bb5967abe1b3c3e49e5a15e1a4ad63f7b7a3d2876b26fbf187` |
| SHA3-384 | `e64394caadb31d748bd996a0e36f949aeed7af7762f89c6bae707bb3ec4543d4cad64439bf55762b55319228c0142c85` |
| TLSH | `T1924112A3FD7888B3748C453C664E219A75860E3B4C297DA550D7F8A83C6C149F558B30` |
| SSDEEP | `48:qMexYZvZGiUP6MAyflaVUH4dy/WcifBMMmH2UZli9AC19tM8:HZvZGJRnfNsy/WcifXUZSM8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_6644dc87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6644dc87434299bb5967abe1b3c3e49e5a15e1a4ad63f7b7a3d2876b26fbf187"
    family = "unknown"
    file_name = "z"
    file_type = "sh"
    first_seen = "2026-12-22 02:07:04"
  condition:
    hash.sha256(0, filesize) == "6644dc87434299bb5967abe1b3c3e49e5a15e1a4ad63f7b7a3d2876b26fbf187"
}
```

### Sample 78: `aa0b18508a413999`

| Field | Value |
|---|---|
| SHA-256 | `aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1` |
| Family label | `Foxveil` |
| File name | `macho_aa0b18508a41.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:04:54` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4bc9acb0032c6e6225600948150a56b4` |
| SHA-1 | `febb7f737753768a7fad978a83daa6711314e995` |
| SHA-256 | `aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1` |
| SHA3-384 | `67e3a8a8117db5b43350857ebede7ed7a562ed7f8ced2871b30808553a9edc2f30c9e3566b16272be7931042d9a76ccb` |
| TLSH | `T1D1062380EB760366E59746726C1D9F2B25507A9A0F08F3FA7234D70A3831A73B1B7365` |
| SSDEEP | `49152:wl5HbvJ+fVxnvkp1ZoNrqF32FCAeA2OlTzff+o60ySmP3yhBbvTwfFjRZ2hFl6lH:+mCA4O9G90ySmZ` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_078_aa0b1850
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1"
    family = "Foxveil"
    file_name = "macho_aa0b18508a41.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:04:54"
  condition:
    hash.sha256(0, filesize) == "aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1"
}
```

### Sample 79: `2922c96f9d6e14b5`

| Field | Value |
|---|---|
| SHA-256 | `2922c96f9d6e14b513cad1b85035b72966875af88f78496c63c7a3b1238764c3` |
| Family label | `Mirai` |
| File name | `splsh4` |
| File type | `elf` |
| First seen | `2026-12-22 02:04:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e689b031b0ff75d04363bc8fbef95c11` |
| SHA-1 | `ff28bcb5f8adc5daaff4479ef43ec61fe945e350` |
| SHA-256 | `2922c96f9d6e14b513cad1b85035b72966875af88f78496c63c7a3b1238764c3` |
| SHA3-384 | `924ea16410afd854a5399ad1da8b4e8fec3e7be33611d100c19d47e14169637ca36361ec98671994031a1f500fafb191` |
| TLSH | `T155B3C062D9291E89D51523B4F0F1DF7A5B23A4A081471EF66CA9C27990C3FD8F4087F8` |
| SSDEEP | `1536:Bf8c2KcFbXaa3diNdpBCJpZ4puD9LEDu4K8v0c7rEQiCxTlBeN59:B0JFbqY0X3CJf4sL1/8RUQislgH9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_2922c96f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2922c96f9d6e14b513cad1b85035b72966875af88f78496c63c7a3b1238764c3"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-22 02:04:06"
  condition:
    hash.sha256(0, filesize) == "2922c96f9d6e14b513cad1b85035b72966875af88f78496c63c7a3b1238764c3"
}
```

### Sample 80: `c2d284724cf1696f`

| Field | Value |
|---|---|
| SHA-256 | `c2d284724cf1696f8be104622c3ad617260579db1a571b62c5eb8d4e47db7753` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 02:04:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab052c4e4df3206eb3f13eec23f7ad54` |
| SHA-1 | `daf8d3ea441676f7aad8872faca8da409ca96919` |
| SHA-256 | `c2d284724cf1696f8be104622c3ad617260579db1a571b62c5eb8d4e47db7753` |
| SHA3-384 | `70c4e9de6db8dda419a33be0f3cbb14a132d3f917684021e732d67542792946f9c5942e18123a612ef847a5727cee27c` |
| TLSH | `T108556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSm:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_080_c2d28472
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2d284724cf1696f8be104622c3ad617260579db1a571b62c5eb8d4e47db7753"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:04:03"
  condition:
    hash.sha256(0, filesize) == "c2d284724cf1696f8be104622c3ad617260579db1a571b62c5eb8d4e47db7753"
}
```

### Sample 81: `83de517530fe8052`

| Field | Value |
|---|---|
| SHA-256 | `83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672` |
| Family label | `Foxveil` |
| File name | `macho_83de517530fe.bin` |
| File type | `macho` |
| First seen | `2026-12-22 02:01:23` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `23189b572564ea66d815c4550d070a57` |
| SHA-1 | `8b40404a9855d6b1fb83f7175f01c1c8ff3e5a18` |
| SHA-256 | `83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672` |
| SHA3-384 | `e8315675d90b11d7863ed7fd31abcec81ce1b3eaa0c6b57150efa523d9ae0400d142dc37db9636e7191632e8bdf59bad` |
| TLSH | `T1951612B06E79A267D5C024B35C284FF668203BB65E08F6E1623482077D385FB759736E` |
| SSDEEP | `49152:lpTqLh+DdJh7jagRHFWi+y0QIcDCkQAJdJxn1E0pHrkS:lxn7` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_081_83de5175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672"
    family = "Foxveil"
    file_name = "macho_83de517530fe.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:01:23"
  condition:
    hash.sha256(0, filesize) == "83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672"
}
```

### Sample 82: `cadde66f2ecc9152`

| Field | Value |
|---|---|
| SHA-256 | `cadde66f2ecc91528be7b3dc5d557d18b69566d467f35d6913bf7f56c96e10d3` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-22 02:01:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5535b5ea226e622f30e04b92e65b949e` |
| SHA-1 | `08fef23229baefe2e5f18eb718ac92bec381dedc` |
| SHA-256 | `cadde66f2ecc91528be7b3dc5d557d18b69566d467f35d6913bf7f56c96e10d3` |
| SHA3-384 | `e9faea2b1168a690aca397686459708df2a4cde76561c26e2aaad4aa9d821ed8cb8d1c59c396581e6c28719b8d42bf77` |
| TLSH | `T103C34A95FD919612CAC21677FB1E428C372717B8D3EA72039D256F20338786B0E3B556` |
| TELFHASH | `t176811126ff541b9ca7c5816441ce9113a3e935de1b1534b6c91dab0f6e82dc3b42ec17` |
| SSDEEP | `3072:Cxmi43T0xbK1RIzUhsj5G+/bG96YaHGdeyBD0rwXOq:Cxy0xe1SA9QaaHGeyucXOq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_cadde66f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cadde66f2ecc91528be7b3dc5d557d18b69566d467f35d6913bf7f56c96e10d3"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-22 02:01:07"
  condition:
    hash.sha256(0, filesize) == "cadde66f2ecc91528be7b3dc5d557d18b69566d467f35d6913bf7f56c96e10d3"
}
```

### Sample 83: `fbde2220cc8a52be`

| Field | Value |
|---|---|
| SHA-256 | `fbde2220cc8a52bec49ef46613e0abefb5b3ee1157eafc9a7ebe2d90f4d665c1` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-22 02:01:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1350a79c2a113b224a2169c5779adce` |
| SHA-1 | `30509737a729ff0399e30c91fa26f4994e6b0f5e` |
| SHA-256 | `fbde2220cc8a52bec49ef46613e0abefb5b3ee1157eafc9a7ebe2d90f4d665c1` |
| SHA3-384 | `480468c3d14b1ff5c8f4922533f4c1d10478770c270134e34f012b8a44c6224d8a02423a7dbed6666647b165c207c5ef` |
| TLSH | `T1D3B34C95BD419A22C6D62677FB1F428C372717B8D3EE32079D256F20338786A0E7B542` |
| TELFHASH | `t112d01282cf00adec721c485a01e6260595fae4fd051054e939ed2ec79372e567115553` |
| SSDEEP | `3072:zjnklqQSIOqjTXIEoKE8MuM5MZWB/YrCncaj2AwXzbf:zjlIfjTXnWfM/rCcw25Xzb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_fbde2220
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbde2220cc8a52bec49ef46613e0abefb5b3ee1157eafc9a7ebe2d90f4d665c1"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-22 02:01:04"
  condition:
    hash.sha256(0, filesize) == "fbde2220cc8a52bec49ef46613e0abefb5b3ee1157eafc9a7ebe2d90f4d665c1"
}
```

### Sample 84: `87cec61f97ef23fb`

| Field | Value |
|---|---|
| SHA-256 | `87cec61f97ef23fbb11b77eedfb42c9a113ee6f1016e0da029e35be5438e7878` |
| Family label | `Mirai` |
| File name | `splarm7` |
| File type | `elf` |
| First seen | `2026-12-22 02:00:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `818555ab77c29843cc48d9a75f0875c8` |
| SHA-1 | `8eb839c8ba669ffa69c79cb91d70e65da54738d8` |
| SHA-256 | `87cec61f97ef23fbb11b77eedfb42c9a113ee6f1016e0da029e35be5438e7878` |
| SHA3-384 | `b057a24804d7c27d678209aeed7125e22a771cda3575b13667edaf5a24139adbe366bdc56ae00d63865ca6dfd702da83` |
| TLSH | `T139D33A5AFD81AF11D9D522BAFE5E118933531BBCE3EA71129D242B2423CB91B0F7B501` |
| TELFHASH | `t1fb411799eff81b9c77d40158d1eaa0399ab131da5b1d28638725fb5f8a43e837035412` |
| SSDEEP | `3072:Gg2RQcvXSiha2uUQsSoOUSYbq0hl3QZ1ZaBuv5I4TzMadUMcASV:GgoQcBbQsSo5lAjZaBuv5IqzTUnASV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_87cec61f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87cec61f97ef23fbb11b77eedfb42c9a113ee6f1016e0da029e35be5438e7878"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-22 02:00:11"
  condition:
    hash.sha256(0, filesize) == "87cec61f97ef23fbb11b77eedfb42c9a113ee6f1016e0da029e35be5438e7878"
}
```

### Sample 85: `d7838be2f67dad0d`

| Field | Value |
|---|---|
| SHA-256 | `d7838be2f67dad0dc355b8af23aba4c54a744b60bba5b7de3fd9ff09728f4416` |
| Family label | `unknown` |
| File name | `mipsel_legacy` |
| File type | `elf` |
| First seen | `2026-12-22 02:00:08` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c4fe82ba1b3b0e2e3470d3618e65de9` |
| SHA-1 | `216f06572fe6a47f6d171d6ea1064c71646186de` |
| SHA-256 | `d7838be2f67dad0dc355b8af23aba4c54a744b60bba5b7de3fd9ff09728f4416` |
| SHA3-384 | `c316e8d67b4a206ff69133fcc5f3bd147886142e7b24b1ef1fba3a0a55c036d3d15d8e0c99090e6e6d71b6fdec70748c` |
| TLSH | `T1C6C32946AE901FEBC01ECE70466B831711DE98DAE3F5732E72B89D8C356D34249D3998` |
| SSDEEP | `1536:0euiRrvBcChHxhJ9Ono8fiiN53tyC/TDaaf0iIdB4zwKW28e4rUg:0ERrvyChHrOPXv3MoDaIPqCg287z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_d7838be2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7838be2f67dad0dc355b8af23aba4c54a744b60bba5b7de3fd9ff09728f4416"
    family = "unknown"
    file_name = "mipsel_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:00:08"
  condition:
    hash.sha256(0, filesize) == "d7838be2f67dad0dc355b8af23aba4c54a744b60bba5b7de3fd9ff09728f4416"
}
```

### Sample 86: `5eb5f0bae397caf1`

| Field | Value |
|---|---|
| SHA-256 | `5eb5f0bae397caf1040a8ec018cc1ebbe4be01d8a40b0f6b6089b0f46934c0da` |
| Family label | `Mirai` |
| File name | `splmpsl` |
| File type | `elf` |
| First seen | `2026-12-22 02:00:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `97389ea59db54e8f93c84a94e7841656` |
| SHA-1 | `f3ec5fc253ab300b9a8386c893220fd3eb2485c7` |
| SHA-256 | `5eb5f0bae397caf1040a8ec018cc1ebbe4be01d8a40b0f6b6089b0f46934c0da` |
| SHA3-384 | `4bcdbe6aadbdda5688d4aef0b226f16d27a079a6561328dda2883422edae56d02282a0a5ede675a040e068aceb431b6e` |
| TLSH | `T1CFE30909BF610FFBD86FCD3746E80B1A258C555722A87B7A3674C518F64B24B0AE3874` |
| SSDEEP | `1536:UL3Cg7B06A7nHerr6jzNhZveCOPHgr1JCzBemKIWAbYVM4kuZhyWt6pUqhKyE4JQ:674Hi6j56COPHO+4dh6zVYDZ3j` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_5eb5f0ba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5eb5f0bae397caf1040a8ec018cc1ebbe4be01d8a40b0f6b6089b0f46934c0da"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-22 02:00:05"
  condition:
    hash.sha256(0, filesize) == "5eb5f0bae397caf1040a8ec018cc1ebbe4be01d8a40b0f6b6089b0f46934c0da"
}
```

### Sample 87: `3fbda6dc73293b53`

| Field | Value |
|---|---|
| SHA-256 | `3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 01:59:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1818f6eeaecc5b03fcc6e229a29952a8` |
| SHA-1 | `887b4a3715995714ce490bee5df2b803c5651916` |
| SHA-256 | `3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1` |
| SHA3-384 | `55669db0a863390bb77918d1555b8807941b5c2f25a818713dc250e4c42b22f4b8bae36d29142854898bea69af0fa007` |
| TLSH | `T1E8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSb:SDjxB4m5n8XlaPWi+d+a4TjxQP4F` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_087_3fbda6dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 01:59:04"
  condition:
    hash.sha256(0, filesize) == "3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1"
}
```

### Sample 88: `a7b5f759084c1403`

| Field | Value |
|---|---|
| SHA-256 | `a7b5f759084c1403bfd24db8e8f1e449172fcb5783bfee65cd02f88af5adedf6` |
| Family label | `Foxveil` |
| File name | `macho_a7b5f759084c.bin` |
| File type | `macho` |
| First seen | `2026-12-22 01:58:17` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11509a5c7f2d9f07c56cb1b87a052efb` |
| SHA-1 | `50d8f1c8842fa87704678c476b18e8e2889b7bf6` |
| SHA-256 | `a7b5f759084c1403bfd24db8e8f1e449172fcb5783bfee65cd02f88af5adedf6` |
| SHA3-384 | `2b24c443c3c2a3a3d5d8f28e82497855335fdeedc4f4cd35ac8ba51a2807c4ba8fcaab5a04694fb4ee21e2cd1e1c4d3a` |
| TLSH | `T1761622546B3526D3E886D0329C4E1F136962AAE74A44F1FF6320FB03393EB53B5A3165` |
| SSDEEP | `49152:5p82wAfHlN3fchjMO5X29tmAxMqGN7wThVuh6dYYrfdNvbmhTwWB3y9Dm0:5p7xKghVR` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_088_a7b5f759
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7b5f759084c1403bfd24db8e8f1e449172fcb5783bfee65cd02f88af5adedf6"
    family = "Foxveil"
    file_name = "macho_a7b5f759084c.bin"
    file_type = "macho"
    first_seen = "2026-12-22 01:58:17"
  condition:
    hash.sha256(0, filesize) == "a7b5f759084c1403bfd24db8e8f1e449172fcb5783bfee65cd02f88af5adedf6"
}
```

### Sample 89: `7d845ced50a2a0b3`

| Field | Value |
|---|---|
| SHA-256 | `7d845ced50a2a0b3f50c5ab8ba9900c79b8d5266c1b7cb96fd08dbf148e8f2f5` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-22 01:57:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `993ef701e697d310437fca40fc5b2ca4` |
| SHA-1 | `7fe48beca7076bda955bd3d301f19a5897d469ae` |
| SHA-256 | `7d845ced50a2a0b3f50c5ab8ba9900c79b8d5266c1b7cb96fd08dbf148e8f2f5` |
| SHA3-384 | `b774e5207d12ae500bf4a4e931e1d30b7ce90e98a71f75ff0a22898dee75c6f1e7cbd2f351142de6340bd80c6bf145bb` |
| TLSH | `T132D33A9AFD81AF11D9D522BAFE5E118933131BBCD3EA71129D245B2523CB91B0F3B502` |
| TELFHASH | `t1b3413525df941bcc57d44358e2dc952d9eb431dd17292453cb257b6f8a83ec2742d423` |
| SSDEEP | `3072:GsESpwwlWBpHMmzlm//XD4AYU7m8q1Eal4HaRWk3YLGUkoDqNT:GsVpwjymzlmX7H4Eal4HaRH3fUTDqNT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_7d845ced
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d845ced50a2a0b3f50c5ab8ba9900c79b8d5266c1b7cb96fd08dbf148e8f2f5"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-22 01:57:05"
  condition:
    hash.sha256(0, filesize) == "7d845ced50a2a0b3f50c5ab8ba9900c79b8d5266c1b7cb96fd08dbf148e8f2f5"
}
```

### Sample 90: `77cb3c48c1c07404`

| Field | Value |
|---|---|
| SHA-256 | `77cb3c48c1c07404774f863e61189222884f9b449cbd276b1c16ebd647caf9c7` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-22 01:56:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c2d6eb479c7240a1c408672a9d4e5b4d` |
| SHA-1 | `b18254589eee054955027d57ec445339249cd727` |
| SHA-256 | `77cb3c48c1c07404774f863e61189222884f9b449cbd276b1c16ebd647caf9c7` |
| SHA3-384 | `b5de091db21e8ebcf460fb4ec20c0079c179913ffb752bb45a6691c9fb91733253f91bad94d6b4f5d799cd539386a449` |
| TLSH | `T1F9C37D45B70C0A83E1675DF03E3F27E1D3EDD9D120F0A685655EAB4A9272E36018AECD` |
| SSDEEP | `1536:vYhfcgijC1gZBIxRRThruOy56RWsDENACfWKbnazAkqwHvwqCxWxWYEKBm5OdMWF:vYrijRZ277rdy5iWvACnbJI9xWK5i+1J` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_77cb3c48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77cb3c48c1c07404774f863e61189222884f9b449cbd276b1c16ebd647caf9c7"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-22 01:56:07"
  condition:
    hash.sha256(0, filesize) == "77cb3c48c1c07404774f863e61189222884f9b449cbd276b1c16ebd647caf9c7"
}
```

### Sample 91: `ab1493146b5a6042`

| Field | Value |
|---|---|
| SHA-256 | `ab1493146b5a6042568b0bc41754eb610b947f1d62605f6c607f2777d17a5719` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-22 01:55:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27efd090113867903e02d2b6c6d20450` |
| SHA-1 | `f14bb6a211b439b2d719c44dc4bd3c33b8865e72` |
| SHA-256 | `ab1493146b5a6042568b0bc41754eb610b947f1d62605f6c607f2777d17a5719` |
| SHA3-384 | `71964c76c02e424d17223c1941e16b9eb1de037b3ea0b9edc3c5cffe9467b7ef5f2372ed6e837c0b78fdbe78c6dff94c` |
| TLSH | `T128D34B56BD819B12D5D116BAFE1E518E331317BCE3EE72129D246B20638B42B0F7B941` |
| SSDEEP | `3072:yWJNWb/u0V2OlyPsJ0CnfECY/h7ppg9MaSobTwW3BE4POCn:yWLWyWyPsJ0qgppgeaVTxE4mCn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_ab149314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab1493146b5a6042568b0bc41754eb610b947f1d62605f6c607f2777d17a5719"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-22 01:55:10"
  condition:
    hash.sha256(0, filesize) == "ab1493146b5a6042568b0bc41754eb610b947f1d62605f6c607f2777d17a5719"
}
```

### Sample 92: `63ff62d46add76a0`

| Field | Value |
|---|---|
| SHA-256 | `63ff62d46add76a02151df17a0dc8efb123013c0b6577020c5e467ee535ceba6` |
| Family label | `Gafgyt` |
| File name | `x86_legacy` |
| File type | `elf` |
| First seen | `2026-12-22 01:55:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `861572616ba2258f95cb339d4a9a286f` |
| SHA-1 | `c3d740380a4d3e533c45fa62fe96bfcfd24bfbad` |
| SHA-256 | `63ff62d46add76a02151df17a0dc8efb123013c0b6577020c5e467ee535ceba6` |
| SHA3-384 | `13529a88ce693c20c0a1ac20249bf252450521c18cc89d751570c8493b2ce1e1466fdbb1ed2071d41efa9d0fd3d828bd` |
| TLSH | `T144734986EB93D2F1F2D302B01126EB6B5E34DD395010E696EB5A3A35ECB1346365E31C` |
| TELFHASH | `t1ce4127f32eba08ecf7d0ac48431b5b166b29d937496031a201f7eca536ebd8241b5c35` |
| SSDEEP | `1536:vesJuH4Hy3PXdeFASgu6aJUBBoIvQacVUZr8kJylKfHsg5q3SmSgork:vesxy3PNeFTg4JQeI4acVUp8k4KfXr/` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_092_63ff62d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63ff62d46add76a02151df17a0dc8efb123013c0b6577020c5e467ee535ceba6"
    family = "Gafgyt"
    file_name = "x86_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 01:55:07"
  condition:
    hash.sha256(0, filesize) == "63ff62d46add76a02151df17a0dc8efb123013c0b6577020c5e467ee535ceba6"
}
```

### Sample 93: `d9c045104ea63ed3`

| Field | Value |
|---|---|
| SHA-256 | `d9c045104ea63ed3b74442ffcdeb74397beeafbe49be829937472ca70ce74ad9` |
| Family label | `Mirai` |
| File name | `nabmpsl` |
| File type | `elf` |
| First seen | `2026-12-22 01:55:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71ea8d697a6d41e48dcd2d81d3354341` |
| SHA-1 | `cc0cb5067f3a2d8340c52716ac0173ec3b149214` |
| SHA-256 | `d9c045104ea63ed3b74442ffcdeb74397beeafbe49be829937472ca70ce74ad9` |
| SHA3-384 | `67064b85edba5498bbf91560833ec8a7706c0355a07b0d2d7b791598c8752f7a7b56aece50b0e0f8f7f763ec96cc202e` |
| TLSH | `T1FCE3F90AAF610FBBD86FCD3706E90B0A258C555722A87B793674C518F64B64B0EE3C74` |
| SSDEEP | `1536:QBl8mUeNQK28VrgSDfth/bLC/PHO8JC/UG+V1HhN4V/3E5Y7kA0Udeh+hkWpKWku:Q+m0j8WSD15C/PHEV3RiA2WkBQ3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_d9c04510
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9c045104ea63ed3b74442ffcdeb74397beeafbe49be829937472ca70ce74ad9"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-22 01:55:04"
  condition:
    hash.sha256(0, filesize) == "d9c045104ea63ed3b74442ffcdeb74397beeafbe49be829937472ca70ce74ad9"
}
```

### Sample 94: `8a5f8146dd29c647`

| Field | Value |
|---|---|
| SHA-256 | `8a5f8146dd29c6471b88ed7d5ad0dc61940a1115a8fe4a5c3c6beb0f938654e6` |
| Family label | `Foxveil` |
| File name | `macho_8a5f8146dd29.bin` |
| File type | `macho` |
| First seen | `2026-12-22 01:54:41` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4cad10c66c2f6691d25a58685bc14ef6` |
| SHA-1 | `aaa4755e15b5ffcffe47fd31ed161ea5dd135e03` |
| SHA-256 | `8a5f8146dd29c6471b88ed7d5ad0dc61940a1115a8fe4a5c3c6beb0f938654e6` |
| SHA3-384 | `82f8bc44ea5dcf6296ffd6513a1ddb6cdb075d37a8e1ce233b06c161f5dec54e0801740b44d578e10bd60a16872b1ba5` |
| TLSH | `T10E1623305E523A2AE99953B43F1F1FD93D6015B109C0A9F79B96CBA63B31AC32453B31` |
| SSDEEP | `49152:Po69SD69tOGFkKqNqEslVfSzgkvNOCZxYqqu0Wzuhk8TA9SriNhm6DkcKLCEWl37:Q5NOCYRY` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_094_8a5f8146
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a5f8146dd29c6471b88ed7d5ad0dc61940a1115a8fe4a5c3c6beb0f938654e6"
    family = "Foxveil"
    file_name = "macho_8a5f8146dd29.bin"
    file_type = "macho"
    first_seen = "2026-12-22 01:54:41"
  condition:
    hash.sha256(0, filesize) == "8a5f8146dd29c6471b88ed7d5ad0dc61940a1115a8fe4a5c3c6beb0f938654e6"
}
```

### Sample 95: `117972d6b62c0ca0`

| Field | Value |
|---|---|
| SHA-256 | `117972d6b62c0ca045858bb06fb31bdefd08643f997470cbd7b55691cab3d67e` |
| Family label | `Mirai` |
| File name | `arm6` |
| File type | `elf` |
| First seen | `2026-12-22 01:52:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `44e2938d2ea11dc22861becf48ad06bb` |
| SHA-1 | `3ad6a69df4f149c65d62c5826aace34149792379` |
| SHA-256 | `117972d6b62c0ca045858bb06fb31bdefd08643f997470cbd7b55691cab3d67e` |
| SHA3-384 | `697f08e15c78765b73c7393a2ecfead04aa64807cccaab0ef5deb848b903f0ab5b19eef3fcea0faa764a14ab47720b1f` |
| TLSH | `T12ED34C56BD819B11D5D116BAFE1E518E331317BCE3EE72129D246B20778B82B0F3B942` |
| SSDEEP | `3072:aaCnt+VNo4T7xXtHGx7Zpf3HyR95apmrsmLokxvtuf:aa+ta7xXtcHyRvaigkxluf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_117972d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "117972d6b62c0ca045858bb06fb31bdefd08643f997470cbd7b55691cab3d67e"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-22 01:52:04"
  condition:
    hash.sha256(0, filesize) == "117972d6b62c0ca045858bb06fb31bdefd08643f997470cbd7b55691cab3d67e"
}
```

### Sample 96: `bb6453876de06440`

| Field | Value |
|---|---|
| SHA-256 | `bb6453876de06440a62e759f54d253eb4879a07ce7bd7aac2377a76d24cf0846` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-22 01:51:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c082969a52ed6a789e3ca64fc6f3347d` |
| SHA-1 | `f7809e79d3f4942aa27323bbfd731e4d11dd9682` |
| SHA-256 | `bb6453876de06440a62e759f54d253eb4879a07ce7bd7aac2377a76d24cf0846` |
| SHA3-384 | `af0f3a65daa248767d2ec33fb35f7be6c81af9e36be5fc6fcd09da03fd08e3aec2eac88c8f34f2cdecce238197598e78` |
| TLSH | `T174556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSn:SDjxB4m5n8XlaPWi+d+a4TjxQP4Z` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_096_bb645387
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb6453876de06440a62e759f54d253eb4879a07ce7bd7aac2377a76d24cf0846"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 01:51:06"
  condition:
    hash.sha256(0, filesize) == "bb6453876de06440a62e759f54d253eb4879a07ce7bd7aac2377a76d24cf0846"
}
```

### Sample 97: `afc9b79779d19feb`

| Field | Value |
|---|---|
| SHA-256 | `afc9b79779d19feb405c34d77ddb3f845d0078fb518ab9d16cb74b93deae1ab1` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-22 01:50:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94d10bc9ce40085de6108bdc7dda8606` |
| SHA-1 | `0f5b9c1b61376ac534af73d802fc415db0410154` |
| SHA-256 | `afc9b79779d19feb405c34d77ddb3f845d0078fb518ab9d16cb74b93deae1ab1` |
| SHA3-384 | `288d6bb737403a2b6f79517d7d3ecf20fed20cd482daa1b92683179ebb4317c67bf8d478286b04152fc6ab868c7a560f` |
| TLSH | `T1F5B33A95FD519612CAC22677FB1F428C772B17B8D3EA32039D256F20238786B0E7B546` |
| TELFHASH | `t1ffd08077ee4ce57c7715541100ed17447690f47a5d1210e6459c0d49c743813722774d` |
| SSDEEP | `3072:uVMz8A7QQx5y72PNTAHVr0kR6BFwCiYBMrcGNZiwXOI:KMo8x072PNIyHBn5BMgyZXXOI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_afc9b797
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afc9b79779d19feb405c34d77ddb3f845d0078fb518ab9d16cb74b93deae1ab1"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-22 01:50:10"
  condition:
    hash.sha256(0, filesize) == "afc9b79779d19feb405c34d77ddb3f845d0078fb518ab9d16cb74b93deae1ab1"
}
```

### Sample 98: `90665ed7a21a3d00`

| Field | Value |
|---|---|
| SHA-256 | `90665ed7a21a3d00953311d4fec792a6a1d401a9e04247425c0b9766c2ac267c` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-22 01:50:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30973ad667f2f5a478fe06ea04cc9dee` |
| SHA-1 | `b2d58308df2ad10900e0a703b8e7def756ca27de` |
| SHA-256 | `90665ed7a21a3d00953311d4fec792a6a1d401a9e04247425c0b9766c2ac267c` |
| SHA3-384 | `042f0e90e2ce9ae004e22c956c4acea383a1ca1cb9961d0a33e16dd30700ac4fadca044029567408011988dc742069f9` |
| TLSH | `T143B34C55BD419A12C6C52677FB1F428C372B17F8D3EA3207DD256F20238786A0E7B686` |
| TELFHASH | `t178710f57fb601e8cbbcc42a561dea02a5bfc34ad27152452866c7b4f0e52e82703dc1b` |
| SSDEEP | `3072:nhvIAWQlzLYwgGnuUKVfMuM5UmVR8YKvEOmdLuwXzyh:nhvZLYwFu8fUmKvFSL7Xzy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_90665ed7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90665ed7a21a3d00953311d4fec792a6a1d401a9e04247425c0b9766c2ac267c"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-22 01:50:07"
  condition:
    hash.sha256(0, filesize) == "90665ed7a21a3d00953311d4fec792a6a1d401a9e04247425c0b9766c2ac267c"
}
```

### Sample 99: `fd14d4d4304df129`

| Field | Value |
|---|---|
| SHA-256 | `fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-22 01:50:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c27f68f45431c456e9450624903fa55` |
| SHA-1 | `b3913f55871a7cff6a37fd0e56ade44e22ad734b` |
| SHA-256 | `fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb` |
| SHA3-384 | `4d57341894718e26d607c452af166f0758ff989347cae5460e607f6f99e66b79272cecdeed4785beca189f2c92be8473` |
| TLSH | `T13BC34B95BD419A12C6C11677FB1E428C3B2B17F8D3EA3207DD246F20778B86A0E7B546` |
| TELFHASH | `t13bd0124357c08adca69c985000ea3a046af8fcb9650550d476bc6d16d731d177024a82` |
| SSDEEP | `3072:VgjlA3FL+1M+/gWEzyYKNgn2v8xYk85NxaxwXz8:VgGL+1Pvjvk8LEeXz8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_fd14d4d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-22 01:50:04"
  condition:
    hash.sha256(0, filesize) == "fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb"
}
```

### Sample 100: `1fd3cd10da360325`

| Field | Value |
|---|---|
| SHA-256 | `1fd3cd10da3603253cb94c1a3a82462c9cdbbb67b91da760ecec2e924399b061` |
| Family label | `Foxveil` |
| File name | `macho_1fd3cd10da36.bin` |
| File type | `macho` |
| First seen | `2026-12-22 01:49:55` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c537f5a224280d2fe168c954422dd908` |
| SHA-1 | `ae6076950824a390d555430af452a0df0db2c7ce` |
| SHA-256 | `1fd3cd10da3603253cb94c1a3a82462c9cdbbb67b91da760ecec2e924399b061` |
| SHA3-384 | `548f23c5616b5d2f06e94201cadd5baaadd3f2cc61031f5ee4ada54ce6119d4704df971532df7895969ef601f6f0dd35` |
| TLSH | `T1AA161210CF5FA1A6C85550339CDB0B6646B02D81CD4CFEF903A1A766DE37693B2528BB` |
| SSDEEP | `49152:6prRrqyyezvqttDuIXTivvrgh737ItJH1UQiqEDRaXbNeu1L2PlXmlk:6pFJwcYJ` |

#### Technical Assessment

- The sample is tracked as `Foxveil` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Foxveil_100_1fd3cd10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1fd3cd10da3603253cb94c1a3a82462c9cdbbb67b91da760ecec2e924399b061"
    family = "Foxveil"
    file_name = "macho_1fd3cd10da36.bin"
    file_type = "macho"
    first_seen = "2026-12-22 01:49:55"
  condition:
    hash.sha256(0, filesize) == "1fd3cd10da3603253cb94c1a3a82462c9cdbbb67b91da760ecec2e924399b061"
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
 * Generated: 2026-12-22T06:50:13.746403+00:00
 */

rule MalwareBazaar_unknown_001_d27cb40d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df"
    family = "unknown"
    file_name = "d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df"
    file_type = "elf"
    first_seen = "2026-12-22 06:44:20"
  condition:
    hash.sha256(0, filesize) == "d27cb40d5207441166b615a53e9e7d05488d315d5dfe26bed23168a3eea906df"
}

rule MalwareBazaar_Mirai_002_579f6627
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "579f6627f9308a405d480d819205afee654c996ca9d1c3f868e0d78ffced4019"
    family = "Mirai"
    file_name = "kworkerd-scsi"
    file_type = "elf"
    first_seen = "2026-12-22 06:40:11"
  condition:
    hash.sha256(0, filesize) == "579f6627f9308a405d480d819205afee654c996ca9d1c3f868e0d78ffced4019"
}

rule MalwareBazaar_Mirai_003_fdfe0cd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdfe0cd8ed7b517454196c17390878e01bf3c26ed37c82019789246a26a99708"
    family = "Mirai"
    file_name = "kworkerd-crypto"
    file_type = "elf"
    first_seen = "2026-12-22 06:40:08"
  condition:
    hash.sha256(0, filesize) == "fdfe0cd8ed7b517454196c17390878e01bf3c26ed37c82019789246a26a99708"
}

rule MalwareBazaar_BlueFox_004_ca6d6555
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439"
    family = "BlueFox"
    file_name = "vmware.exe"
    file_type = "exe"
    first_seen = "2026-12-22 06:39:19"
  condition:
    hash.sha256(0, filesize) == "ca6d6555b349612637522e8506592ccaa5b0435f2a9af35aab77520cab495439"
}

rule MalwareBazaar_Mirai_005_0f181b1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f181b1c860b44a067c138c2d78ead3142d4eb00ff2bdeb5522da3f964e7d843"
    family = "Mirai"
    file_name = "kworkerd-softirq"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:17"
  condition:
    hash.sha256(0, filesize) == "0f181b1c860b44a067c138c2d78ead3142d4eb00ff2bdeb5522da3f964e7d843"
}

rule MalwareBazaar_Mirai_006_d4251c74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4251c74ef0a2fd3c86fd2c5d32cf6337e8d12b3fc0860144ecc79c18ab752ec"
    family = "Mirai"
    file_name = "kworkerd-mm"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:14"
  condition:
    hash.sha256(0, filesize) == "d4251c74ef0a2fd3c86fd2c5d32cf6337e8d12b3fc0860144ecc79c18ab752ec"
}

rule MalwareBazaar_Mirai_007_cc27c152
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc27c152e4d16b9fa056f3cbd4de8a73a4b0cb6100efbe9d19193a7610f1fdbd"
    family = "Mirai"
    file_name = "kworkerd-irq"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:11"
  condition:
    hash.sha256(0, filesize) == "cc27c152e4d16b9fa056f3cbd4de8a73a4b0cb6100efbe9d19193a7610f1fdbd"
}

rule MalwareBazaar_Mirai_008_a880714c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a880714c7cf268f1d2933f9ee14a009bea28a754fef4b27c32fabb92980354c8"
    family = "Mirai"
    file_name = "kworkerd-irq-bal"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:08"
  condition:
    hash.sha256(0, filesize) == "a880714c7cf268f1d2933f9ee14a009bea28a754fef4b27c32fabb92980354c8"
}

rule MalwareBazaar_Mirai_009_590eee28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "590eee28ef439721c985bc9efa656fe80e4025149b558db89246892f3299911a"
    family = "Mirai"
    file_name = "kworkerd-writeback"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:06"
  condition:
    hash.sha256(0, filesize) == "590eee28ef439721c985bc9efa656fe80e4025149b558db89246892f3299911a"
}

rule MalwareBazaar_Mirai_010_01e90f54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01e90f5464734ddc5e7e6ae3e7c51cc5e23d40f13d852c4caf70344e6cb25951"
    family = "Mirai"
    file_name = "kworkerd-blkcg"
    file_type = "elf"
    first_seen = "2026-12-22 06:39:03"
  condition:
    hash.sha256(0, filesize) == "01e90f5464734ddc5e7e6ae3e7c51cc5e23d40f13d852c4caf70344e6cb25951"
}

rule MalwareBazaar_unknown_011_b8615e05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890"
    family = "unknown"
    file_name = "b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890.apk"
    file_type = "apk"
    first_seen = "2026-12-22 06:36:50"
  condition:
    hash.sha256(0, filesize) == "b8615e053aa14736257f9917b4e3218c1a6af6ff563299a2afbd3fcf1f737890"
}

rule MalwareBazaar_RemusStealer_012_cf4dd00a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a"
    family = "RemusStealer"
    file_name = "cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a.exe"
    file_type = "exe"
    first_seen = "2026-12-22 06:23:17"
  condition:
    hash.sha256(0, filesize) == "cf4dd00a20eb4dedb8507bf5645d04cb78bf3618c9b11ab5628725552a7dd01a"
}

rule MalwareBazaar_RemusStealer_013_1afccb1b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc"
    family = "RemusStealer"
    file_name = "optimizer.exe"
    file_type = "exe"
    first_seen = "2026-12-22 05:54:38"
  condition:
    hash.sha256(0, filesize) == "1afccb1b062fb0de124b463d8118c73f3dc72d4da71f16e4e296ec581395c8dc"
}

rule MalwareBazaar_Efimer_014_b17b059d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0"
    family = "Efimer"
    file_name = "getter.php"
    file_type = "exe"
    first_seen = "2026-12-22 05:52:31"
  condition:
    hash.sha256(0, filesize) == "b17b059da685353199fa4cbb9fd42900a107820945e6211bd93ff5143da8b4d0"
}

rule MalwareBazaar_Hajime_015_0dee8daa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-22 05:51:03"
  condition:
    hash.sha256(0, filesize) == "0dee8daad3f11fb6e63ab62b936022f78b11be87f600689d9636dff74d1ac9b6"
}

rule MalwareBazaar_unknown_016_46a230a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08"
    family = "unknown"
    file_name = "311ee05ef0074f87b95b91197764126c.MSG"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:48"
  condition:
    hash.sha256(0, filesize) == "46a230a230e34329ec69d7840613ec208f694654cbf0befddcb406075df2dd08"
}

rule MalwareBazaar_unknown_017_ff40bdce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b"
    family = "unknown"
    file_name = "entity-XkZN2qEY"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:46"
  condition:
    hash.sha256(0, filesize) == "ff40bdce7780e6e8277e62ef499217261515e74980985f20864e813f1d887c5b"
}

rule MalwareBazaar_unknown_018_efd85a0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efd85a0b45c522805f7d39f6c67224b399e5f8c0ab10cc0b298d719dca0645a3"
    family = "unknown"
    file_name = "24b0587ec58e472886b27d5da7d9d6a5.MSG"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:43"
  condition:
    hash.sha256(0, filesize) == "efd85a0b45c522805f7d39f6c67224b399e5f8c0ab10cc0b298d719dca0645a3"
}

rule MalwareBazaar_unknown_019_6f78a2b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f78a2b31c507a8e03a5a6f02154a7815c6563f3f01b04369ffbf4537ed6bec6"
    family = "unknown"
    file_name = "md5001000134974.tmp"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:40"
  condition:
    hash.sha256(0, filesize) == "6f78a2b31c507a8e03a5a6f02154a7815c6563f3f01b04369ffbf4537ed6bec6"
}

rule MalwareBazaar_unknown_020_d0869c85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0869c85fe891c3040594db8ae7212f148061ddb7fc3ad6408361346646dab69"
    family = "unknown"
    file_name = "INBOX-1"
    file_type = "exe"
    first_seen = "2026-12-22 05:50:37"
  condition:
    hash.sha256(0, filesize) == "d0869c85fe891c3040594db8ae7212f148061ddb7fc3ad6408361346646dab69"
}

rule MalwareBazaar_unknown_021_cc399c4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc399c4f2f029a09ec042599330f75d8696c2c3bc4437a40e8d330d8adc6719a"
    family = "unknown"
    file_name = "agent.sh"
    file_type = "sh"
    first_seen = "2026-12-22 05:50:04"
  condition:
    hash.sha256(0, filesize) == "cc399c4f2f029a09ec042599330f75d8696c2c3bc4437a40e8d330d8adc6719a"
}

rule MalwareBazaar_GhostBatRAT_022_39baee28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66"
    family = "GhostBatRAT"
    file_name = "39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66.apk"
    file_type = "apk"
    first_seen = "2026-12-22 05:46:03"
  condition:
    hash.sha256(0, filesize) == "39baee281798c97f278a2073dc6c8a927c3cafa5d59283b9ea5d687f982bab66"
}

rule MalwareBazaar_unknown_023_1299613c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca"
    family = "unknown"
    file_name = "1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca.apk"
    file_type = "apk"
    first_seen = "2026-12-22 05:45:23"
  condition:
    hash.sha256(0, filesize) == "1299613cd50b2930aa21ed867a4391606be1bcb6fd19fab40965a66ca689f9ca"
}

rule MalwareBazaar_CoinMiner_024_c4de7d64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad"
    family = "CoinMiner"
    file_name = "ksad"
    file_type = "sh"
    first_seen = "2026-12-22 05:19:03"
  condition:
    hash.sha256(0, filesize) == "c4de7d641a49bb71e0e40041f3b64d4c39fc4900d4156ae8da9b66e226c3a2ad"
}

rule MalwareBazaar_unknown_025_53cce954
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53cce9546b2227e681f38e24f426106ec082ff28cb0917e66b2b25ddfbc148d4"
    family = "unknown"
    file_name = ".tk"
    file_type = "elf"
    first_seen = "2026-12-22 05:05:14"
  condition:
    hash.sha256(0, filesize) == "53cce9546b2227e681f38e24f426106ec082ff28cb0917e66b2b25ddfbc148d4"
}

rule MalwareBazaar_unknown_026_0deb1656
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0deb165601a0118255cc7005933afbaae6b3c3696e22b04105bcbc8c3dd9fe9f"
    family = "unknown"
    file_name = ".tk"
    file_type = "elf"
    first_seen = "2026-12-22 05:05:07"
  condition:
    hash.sha256(0, filesize) == "0deb165601a0118255cc7005933afbaae6b3c3696e22b04105bcbc8c3dd9fe9f"
}

rule MalwareBazaar_unknown_027_37e8a9ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37e8a9ed8b4828be4ccd395e222be21feff7391599462c7d27413e74afe44e76"
    family = "unknown"
    file_name = ".tk"
    file_type = "elf"
    first_seen = "2026-12-22 05:04:05"
  condition:
    hash.sha256(0, filesize) == "37e8a9ed8b4828be4ccd395e222be21feff7391599462c7d27413e74afe44e76"
}

rule MalwareBazaar_Foxveil_028_f22b9d21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f22b9d214a0be57ee0a7183376610de9679a682dc8488f0957bb90f0e9142999"
    family = "Foxveil"
    file_name = "macho_f22b9d214a0b.bin"
    file_type = "macho"
    first_seen = "2026-12-22 04:50:55"
  condition:
    hash.sha256(0, filesize) == "f22b9d214a0be57ee0a7183376610de9679a682dc8488f0957bb90f0e9142999"
}

rule MalwareBazaar_unknown_029_f520d041
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f520d04152e7acbfa03e1884108727b5838daf9bcc03aa6b43fae01797896dec"
    family = "unknown"
    file_name = "a106d4c443d5.elf"
    file_type = "elf"
    first_seen = "2026-12-22 04:49:55"
  condition:
    hash.sha256(0, filesize) == "f520d04152e7acbfa03e1884108727b5838daf9bcc03aa6b43fae01797896dec"
}

rule MalwareBazaar_unknown_030_4641fa6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4641fa6e2f366fa1aa3c4d5fbb0b5a7cf43d1f47822c38a608c90a7d64834c9f"
    family = "unknown"
    file_name = "16dc69ea6883.elf"
    file_type = "elf"
    first_seen = "2026-12-22 04:49:44"
  condition:
    hash.sha256(0, filesize) == "4641fa6e2f366fa1aa3c4d5fbb0b5a7cf43d1f47822c38a608c90a7d64834c9f"
}

rule MalwareBazaar_unknown_031_920f5d5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411"
    family = "unknown"
    file_name = "920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411"
    file_type = "elf"
    first_seen = "2026-12-22 04:44:08"
  condition:
    hash.sha256(0, filesize) == "920f5d5aa9e57b00f08fdbee6249d3ddaa3b27e933e649e0aa541c8cd0c95411"
}

rule MalwareBazaar_unknown_032_ff32ac4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a"
    family = "unknown"
    file_name = "ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a.apk"
    file_type = "apk"
    first_seen = "2026-12-22 04:34:14"
  condition:
    hash.sha256(0, filesize) == "ff32ac4c36b2ee35a6cb617477e4f59e1bbc1e0e0f6598b3fe7d26c549e1311a"
}

rule MalwareBazaar_unknown_033_b4232358
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b42323587800e99a788519b0803cdc253d1ce262006a5250bb72cd01631d14eb"
    family = "unknown"
    file_name = ".Shw"
    file_type = "sh"
    first_seen = "2026-12-22 04:20:04"
  condition:
    hash.sha256(0, filesize) == "b42323587800e99a788519b0803cdc253d1ce262006a5250bb72cd01631d14eb"
}

rule MalwareBazaar_unknown_034_736f4621
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "736f46217fa06323906411979bbe08d56d99df66c853e0115533e0349c0beba5"
    family = "unknown"
    file_name = "upd.exe"
    file_type = "exe"
    first_seen = "2026-12-22 04:18:03"
  condition:
    hash.sha256(0, filesize) == "736f46217fa06323906411979bbe08d56d99df66c853e0115533e0349c0beba5"
}

rule MalwareBazaar_ValleyRAT_035_708a8167
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "708a816744965212e51df4d0eea39e0fc102ca295e3908e83caf99ce28c10ab4"
    family = "ValleyRAT"
    file_name = "Snipaste-2.11.msi"
    file_type = "msi"
    first_seen = "2026-12-22 04:14:33"
  condition:
    hash.sha256(0, filesize) == "708a816744965212e51df4d0eea39e0fc102ca295e3908e83caf99ce28c10ab4"
}

rule MalwareBazaar_ValleyRAT_036_621aa2e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "621aa2e0dd814a21d418669756b50a22d48a1c588b7826447eda34518dec256a"
    family = "ValleyRAT"
    file_name = "dpinst_x64.in.07.exe"
    file_type = "exe"
    first_seen = "2026-12-22 04:14:00"
  condition:
    hash.sha256(0, filesize) == "621aa2e0dd814a21d418669756b50a22d48a1c588b7826447eda34518dec256a"
}

rule MalwareBazaar_NanoCore_037_f2b423a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a"
    family = "NanoCore"
    file_name = "C47CF3C6BA2576AA8019C7FE0CCCB6D0.exe"
    file_type = "exe"
    first_seen = "2026-12-22 04:10:07"
  condition:
    hash.sha256(0, filesize) == "f2b423a3ba5f7fd8e80c15297d5a264996783bb11379fbb27d5c751e7f7d880a"
}

rule MalwareBazaar_unknown_038_b49f4172
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b49f417247ec5d92ab8e21e66a958f76c3707c351e5b7b5081ae9a7f5b7ef36e"
    family = "unknown"
    file_name = "AEONShopping.apk"
    file_type = "apk"
    first_seen = "2026-12-22 04:08:52"
  condition:
    hash.sha256(0, filesize) == "b49f417247ec5d92ab8e21e66a958f76c3707c351e5b7b5081ae9a7f5b7ef36e"
}

rule MalwareBazaar_unknown_039_b8b08541
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8b0854126f2f3d37013e524bf9457820a0be6972f4a570ef9722b59ee3d155b"
    family = "unknown"
    file_name = "biccamera.apk"
    file_type = "apk"
    first_seen = "2026-12-22 04:08:24"
  condition:
    hash.sha256(0, filesize) == "b8b0854126f2f3d37013e524bf9457820a0be6972f4a570ef9722b59ee3d155b"
}

rule MalwareBazaar_Hajime_040_c759bc01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a"
    family = "Hajime"
    file_name = "c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a"
    file_type = "elf"
    first_seen = "2026-12-22 04:05:08"
  condition:
    hash.sha256(0, filesize) == "c759bc01327f69c52f13ca0fa97dfcaf3681530b39f434d8462eb225ce202e7a"
}

rule MalwareBazaar_njrat_041_5ea1324b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a"
    family = "njrat"
    file_name = "B5D4D8079EDF8EC2E85C2B3DF8611C97.exe"
    file_type = "exe"
    first_seen = "2026-12-22 03:55:07"
  condition:
    hash.sha256(0, filesize) == "5ea1324b98b11a04da77625500c2d609c6bb927758814238e2089df6bcbd2f7a"
}

rule MalwareBazaar_unknown_042_ed8ca9be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14"
    family = "unknown"
    file_name = "ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14"
    file_type = "sh"
    first_seen = "2026-12-22 03:48:07"
  condition:
    hash.sha256(0, filesize) == "ed8ca9bea0778283644058656be7253bc5a3f190502dafb9fa2808286682bd14"
}

rule MalwareBazaar_unknown_043_38791691
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38791691fd2b2a6848a95a7b4af61d30f63ff2f90d810854159adef463ad62e0"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 03:45:05"
  condition:
    hash.sha256(0, filesize) == "38791691fd2b2a6848a95a7b4af61d30f63ff2f90d810854159adef463ad62e0"
}

rule MalwareBazaar_unknown_044_09240948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
    family = "unknown"
    file_name = "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
    file_type = "elf"
    first_seen = "2026-12-22 03:30:10"
  condition:
    hash.sha256(0, filesize) == "092409489baa2acf41e31daa73ef534930513b8a8d70ea567e37190ade3ab5eb"
}

rule MalwareBazaar_Mirai_045_77b2bad3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea"
    family = "Mirai"
    file_name = "77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea"
    file_type = "elf"
    first_seen = "2026-12-22 03:23:53"
  condition:
    hash.sha256(0, filesize) == "77b2bad3ffd222566c1dae6c44f0a0ac8a3eb69c6cc5bf394c92b383b1aaf9ea"
}

rule MalwareBazaar_unknown_046_30556d78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30556d78063ecc285ceae35a72370115ef1bf2bca72687ef072a75b54d429f29"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 03:08:03"
  condition:
    hash.sha256(0, filesize) == "30556d78063ecc285ceae35a72370115ef1bf2bca72687ef072a75b54d429f29"
}

rule MalwareBazaar_WannaCry_047_0126be37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77"
    family = "WannaCry"
    file_name = "0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77"
    file_type = "dll"
    first_seen = "2026-12-22 03:05:47"
  condition:
    hash.sha256(0, filesize) == "0126be37316ab1503dd2b8b8b04a0cdeac3898c9762db907e0be54246c7bfd77"
}

rule MalwareBazaar_Hajime_048_6eca167e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1"
    family = "Hajime"
    file_name = "6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1"
    file_type = "elf"
    first_seen = "2026-12-22 03:00:08"
  condition:
    hash.sha256(0, filesize) == "6eca167ef989c14604a060b15d09bceefd640f64d871dbc9b71f98676224b4d1"
}

rule MalwareBazaar_Foxveil_049_74853de2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74853de22684b68f72d40596749756e6fdcc637452d4efaec7b89329d888b207"
    family = "Foxveil"
    file_name = "macho_74853de22684.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:30:03"
  condition:
    hash.sha256(0, filesize) == "74853de22684b68f72d40596749756e6fdcc637452d4efaec7b89329d888b207"
}

rule MalwareBazaar_Foxveil_050_33390d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7"
    family = "Foxveil"
    file_name = "macho_33390d038a90.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:28:49"
  condition:
    hash.sha256(0, filesize) == "33390d038a90aed7bcf7f5729e72c6b5a9db3c4d11cdd141216df9e3b9180eb7"
}

rule MalwareBazaar_Foxveil_051_369c9896
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314"
    family = "Foxveil"
    file_name = "macho_369c9896d6a3.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:27:34"
  condition:
    hash.sha256(0, filesize) == "369c9896d6a3004615de8f12da686ef90bc5f9d70391baafa2385a03a14a1314"
}

rule MalwareBazaar_Foxveil_052_f76b48ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900"
    family = "Foxveil"
    file_name = "macho_f76b48ea57bf.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:26:20"
  condition:
    hash.sha256(0, filesize) == "f76b48ea57bff40ccca8f09dd64dd2d2fb47b5fe59b408ad894b65b198050900"
}

rule MalwareBazaar_Foxveil_053_1360f21c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696"
    family = "Foxveil"
    file_name = "macho_1360f21c13de.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:25:05"
  condition:
    hash.sha256(0, filesize) == "1360f21c13defb6abfb70dc2302a4790443738bb93954924b8b5f6db630f1696"
}

rule MalwareBazaar_Foxveil_054_7f924bc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9"
    family = "Foxveil"
    file_name = "macho_7f924bc61a33.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:23:50"
  condition:
    hash.sha256(0, filesize) == "7f924bc61a335e8bd3a7785ae5faf0fe07e33d4675fdfdab821bc8e00f8067a9"
}

rule MalwareBazaar_unknown_055_445cf415
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "445cf4157b6aea8618ef93b449f0821c3b24732973f26c915c86026782988ee3"
    family = "unknown"
    file_name = "mips_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:22:03"
  condition:
    hash.sha256(0, filesize) == "445cf4157b6aea8618ef93b449f0821c3b24732973f26c915c86026782988ee3"
}

rule MalwareBazaar_Prometei_056_e07698ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e07698ca75f68f3a015d23708fbf5b93b1f213adde08d5502723f58bf0ce6033"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:21:04"
  condition:
    hash.sha256(0, filesize) == "e07698ca75f68f3a015d23708fbf5b93b1f213adde08d5502723f58bf0ce6033"
}

rule MalwareBazaar_unknown_057_b9e1df0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9e1df0fb014affc2e77c45722c277b0154f0abf11c141c97e6f7da5c24b8dfd"
    family = "unknown"
    file_name = "x64_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:18:04"
  condition:
    hash.sha256(0, filesize) == "b9e1df0fb014affc2e77c45722c277b0154f0abf11c141c97e6f7da5c24b8dfd"
}

rule MalwareBazaar_Foxveil_058_b3486b8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67"
    family = "Foxveil"
    file_name = "macho_b3486b8d2242.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:17:13"
  condition:
    hash.sha256(0, filesize) == "b3486b8d22426fd7f201194aa025ecac340a3318f2bde8b5962c2df220a47c67"
}

rule MalwareBazaar_unknown_059_0cd7b249
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0cd7b249e1843f1a7a9503d49a836bc460ae98f7adb257fdecf1eadcffb790bb"
    family = "unknown"
    file_name = "nomp"
    file_type = "sh"
    first_seen = "2026-12-22 02:17:07"
  condition:
    hash.sha256(0, filesize) == "0cd7b249e1843f1a7a9503d49a836bc460ae98f7adb257fdecf1eadcffb790bb"
}

rule MalwareBazaar_Prometei_060_713bb6e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "713bb6e5e294550c87f0b2220758bac458c67422ff248dc432eb74a0f4fe9772"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:17:04"
  condition:
    hash.sha256(0, filesize) == "713bb6e5e294550c87f0b2220758bac458c67422ff248dc432eb74a0f4fe9772"
}

rule MalwareBazaar_unknown_061_2d6422bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d6422bbb04d8334eb958dfb1467e39428594a8cf2ca9a4aa57a202d1d4b984d"
    family = "unknown"
    file_name = "multi"
    file_type = "sh"
    first_seen = "2026-12-22 02:16:06"
  condition:
    hash.sha256(0, filesize) == "2d6422bbb04d8334eb958dfb1467e39428594a8cf2ca9a4aa57a202d1d4b984d"
}

rule MalwareBazaar_Prometei_062_3dcfda2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3dcfda2e8d75416bc03e65619e2285f1b8a7e58da986ee98751fc12fa6bae570"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:16:04"
  condition:
    hash.sha256(0, filesize) == "3dcfda2e8d75416bc03e65619e2285f1b8a7e58da986ee98751fc12fa6bae570"
}

rule MalwareBazaar_njrat_063_bd9fee22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230"
    family = "njrat"
    file_name = "069a474c8bbe0d677a8ec24fd822082b.exe"
    file_type = "exe"
    first_seen = "2026-12-22 02:15:13"
  condition:
    hash.sha256(0, filesize) == "bd9fee220d67dd83ce7d61f66ffddd402e284f7af9d1eedb5eaa5b0a9903d230"
}

rule MalwareBazaar_njrat_064_cf8de92e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353"
    family = "njrat"
    file_name = "0B67271E0A184A7985E6343FF205A4C5.exe"
    file_type = "exe"
    first_seen = "2026-12-22 02:15:08"
  condition:
    hash.sha256(0, filesize) == "cf8de92e1441d54275c33fc1ebfd7e4aed8243450abc35fc34f502361688f353"
}

rule MalwareBazaar_Foxveil_065_8f6c1554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283"
    family = "Foxveil"
    file_name = "macho_8f6c15540f8e.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:13:42"
  condition:
    hash.sha256(0, filesize) == "8f6c15540f8ebbd5da32f459c2cb78ef2d47f1c0d2daa8661be17a233bbc3283"
}

rule MalwareBazaar_Mirai_066_0381f350
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48"
    family = "Mirai"
    file_name = ".Smips"
    file_type = "elf"
    first_seen = "2026-12-22 02:13:09"
  condition:
    hash.sha256(0, filesize) == "0381f350da169612bfd086f68eb1b0136989612f251b05e617d56a60adba7a48"
}

rule MalwareBazaar_Ngioweb_067_34bf4942
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34bf4942a1b264ff321214e1508c6aa97bc5758fad9f7f03967fc295132a1748"
    family = "Ngioweb"
    file_name = "arm5_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:13:07"
  condition:
    hash.sha256(0, filesize) == "34bf4942a1b264ff321214e1508c6aa97bc5758fad9f7f03967fc295132a1748"
}

rule MalwareBazaar_Mirai_068_73779e0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-22 02:13:04"
  condition:
    hash.sha256(0, filesize) == "73779e0b4f9b3d4d81ccf781746e14e80dcf0112bbd9684981c91669da994033"
}

rule MalwareBazaar_Mirai_069_171c5d13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-22 02:12:04"
  condition:
    hash.sha256(0, filesize) == "171c5d13c0cd2dfc20fb7eb440e3ccf75562d1392396dfca118bdb02a46d0056"
}

rule MalwareBazaar_unknown_070_ed127aa3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe"
    family = "unknown"
    file_name = "ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe.bin"
    file_type = "elf"
    first_seen = "2026-12-22 02:11:27"
  condition:
    hash.sha256(0, filesize) == "ed127aa3b1d26e225fe67433790343937c34408e171c2e99dbbdd1e26fce9cbe"
}

rule MalwareBazaar_Foxveil_071_ce3f2200
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea"
    family = "Foxveil"
    file_name = "macho_ce3f22005cbd.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:10:20"
  condition:
    hash.sha256(0, filesize) == "ce3f22005cbd3e4aeaccd928a07971fa3da4cfcf0f7ef86b9bdca60d1ce52aea"
}

rule MalwareBazaar_unknown_072_a552c790
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a552c790a9be879539ec680f4439685f1eeeacd060e029a6429039d11b0c3843"
    family = "unknown"
    file_name = "xid"
    file_type = "sh"
    first_seen = "2026-12-22 02:09:14"
  condition:
    hash.sha256(0, filesize) == "a552c790a9be879539ec680f4439685f1eeeacd060e029a6429039d11b0c3843"
}

rule MalwareBazaar_Prometei_073_0e75c175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e75c175c377668f89747aace5ed4cc9678e7278c199d472ee309d20b2a67ca2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:11"
  condition:
    hash.sha256(0, filesize) == "0e75c175c377668f89747aace5ed4cc9678e7278c199d472ee309d20b2a67ca2"
}

rule MalwareBazaar_Mirai_074_eeba0c39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:08"
  condition:
    hash.sha256(0, filesize) == "eeba0c39363700c2ddb750f97c7240800a9135314543790a88bb88c102a89665"
}

rule MalwareBazaar_Mirai_075_ef7e9153
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef7e91533c7d6b7cd61109581d35f73dc37326a3d8bca761d843ba39e51cdd4b"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:05"
  condition:
    hash.sha256(0, filesize) == "ef7e91533c7d6b7cd61109581d35f73dc37326a3d8bca761d843ba39e51cdd4b"
}

rule MalwareBazaar_unknown_076_b20c4db8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b20c4db867dbbbd961247989b167c5b2cdeb62d4dc9dfb808e5fce7247b2eea6"
    family = "unknown"
    file_name = "mips64el_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:09:03"
  condition:
    hash.sha256(0, filesize) == "b20c4db867dbbbd961247989b167c5b2cdeb62d4dc9dfb808e5fce7247b2eea6"
}

rule MalwareBazaar_unknown_077_6644dc87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6644dc87434299bb5967abe1b3c3e49e5a15e1a4ad63f7b7a3d2876b26fbf187"
    family = "unknown"
    file_name = "z"
    file_type = "sh"
    first_seen = "2026-12-22 02:07:04"
  condition:
    hash.sha256(0, filesize) == "6644dc87434299bb5967abe1b3c3e49e5a15e1a4ad63f7b7a3d2876b26fbf187"
}

rule MalwareBazaar_Foxveil_078_aa0b1850
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1"
    family = "Foxveil"
    file_name = "macho_aa0b18508a41.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:04:54"
  condition:
    hash.sha256(0, filesize) == "aa0b18508a413999e0be21c8c76b8daba66952c562567498affa310cea7988c1"
}

rule MalwareBazaar_Mirai_079_2922c96f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2922c96f9d6e14b513cad1b85035b72966875af88f78496c63c7a3b1238764c3"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-22 02:04:06"
  condition:
    hash.sha256(0, filesize) == "2922c96f9d6e14b513cad1b85035b72966875af88f78496c63c7a3b1238764c3"
}

rule MalwareBazaar_Prometei_080_c2d28472
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2d284724cf1696f8be104622c3ad617260579db1a571b62c5eb8d4e47db7753"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 02:04:03"
  condition:
    hash.sha256(0, filesize) == "c2d284724cf1696f8be104622c3ad617260579db1a571b62c5eb8d4e47db7753"
}

rule MalwareBazaar_Foxveil_081_83de5175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672"
    family = "Foxveil"
    file_name = "macho_83de517530fe.bin"
    file_type = "macho"
    first_seen = "2026-12-22 02:01:23"
  condition:
    hash.sha256(0, filesize) == "83de517530fe80521a32349a5052dd8dd8095e219bbc88816ce7665a68d17672"
}

rule MalwareBazaar_Mirai_082_cadde66f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cadde66f2ecc91528be7b3dc5d557d18b69566d467f35d6913bf7f56c96e10d3"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-22 02:01:07"
  condition:
    hash.sha256(0, filesize) == "cadde66f2ecc91528be7b3dc5d557d18b69566d467f35d6913bf7f56c96e10d3"
}

rule MalwareBazaar_Mirai_083_fbde2220
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbde2220cc8a52bec49ef46613e0abefb5b3ee1157eafc9a7ebe2d90f4d665c1"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-22 02:01:04"
  condition:
    hash.sha256(0, filesize) == "fbde2220cc8a52bec49ef46613e0abefb5b3ee1157eafc9a7ebe2d90f4d665c1"
}

rule MalwareBazaar_Mirai_084_87cec61f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87cec61f97ef23fbb11b77eedfb42c9a113ee6f1016e0da029e35be5438e7878"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-22 02:00:11"
  condition:
    hash.sha256(0, filesize) == "87cec61f97ef23fbb11b77eedfb42c9a113ee6f1016e0da029e35be5438e7878"
}

rule MalwareBazaar_unknown_085_d7838be2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7838be2f67dad0dc355b8af23aba4c54a744b60bba5b7de3fd9ff09728f4416"
    family = "unknown"
    file_name = "mipsel_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 02:00:08"
  condition:
    hash.sha256(0, filesize) == "d7838be2f67dad0dc355b8af23aba4c54a744b60bba5b7de3fd9ff09728f4416"
}

rule MalwareBazaar_Mirai_086_5eb5f0ba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5eb5f0bae397caf1040a8ec018cc1ebbe4be01d8a40b0f6b6089b0f46934c0da"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-22 02:00:05"
  condition:
    hash.sha256(0, filesize) == "5eb5f0bae397caf1040a8ec018cc1ebbe4be01d8a40b0f6b6089b0f46934c0da"
}

rule MalwareBazaar_Prometei_087_3fbda6dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 01:59:04"
  condition:
    hash.sha256(0, filesize) == "3fbda6dc73293b53542d320911bee6613e91f951be7c027f736d66bc82df9eb1"
}

rule MalwareBazaar_Foxveil_088_a7b5f759
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7b5f759084c1403bfd24db8e8f1e449172fcb5783bfee65cd02f88af5adedf6"
    family = "Foxveil"
    file_name = "macho_a7b5f759084c.bin"
    file_type = "macho"
    first_seen = "2026-12-22 01:58:17"
  condition:
    hash.sha256(0, filesize) == "a7b5f759084c1403bfd24db8e8f1e449172fcb5783bfee65cd02f88af5adedf6"
}

rule MalwareBazaar_Mirai_089_7d845ced
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d845ced50a2a0b3f50c5ab8ba9900c79b8d5266c1b7cb96fd08dbf148e8f2f5"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-22 01:57:05"
  condition:
    hash.sha256(0, filesize) == "7d845ced50a2a0b3f50c5ab8ba9900c79b8d5266c1b7cb96fd08dbf148e8f2f5"
}

rule MalwareBazaar_Mirai_090_77cb3c48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77cb3c48c1c07404774f863e61189222884f9b449cbd276b1c16ebd647caf9c7"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-22 01:56:07"
  condition:
    hash.sha256(0, filesize) == "77cb3c48c1c07404774f863e61189222884f9b449cbd276b1c16ebd647caf9c7"
}

rule MalwareBazaar_Mirai_091_ab149314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab1493146b5a6042568b0bc41754eb610b947f1d62605f6c607f2777d17a5719"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-22 01:55:10"
  condition:
    hash.sha256(0, filesize) == "ab1493146b5a6042568b0bc41754eb610b947f1d62605f6c607f2777d17a5719"
}

rule MalwareBazaar_Gafgyt_092_63ff62d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63ff62d46add76a02151df17a0dc8efb123013c0b6577020c5e467ee535ceba6"
    family = "Gafgyt"
    file_name = "x86_legacy"
    file_type = "elf"
    first_seen = "2026-12-22 01:55:07"
  condition:
    hash.sha256(0, filesize) == "63ff62d46add76a02151df17a0dc8efb123013c0b6577020c5e467ee535ceba6"
}

rule MalwareBazaar_Mirai_093_d9c04510
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9c045104ea63ed3b74442ffcdeb74397beeafbe49be829937472ca70ce74ad9"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-22 01:55:04"
  condition:
    hash.sha256(0, filesize) == "d9c045104ea63ed3b74442ffcdeb74397beeafbe49be829937472ca70ce74ad9"
}

rule MalwareBazaar_Foxveil_094_8a5f8146
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a5f8146dd29c6471b88ed7d5ad0dc61940a1115a8fe4a5c3c6beb0f938654e6"
    family = "Foxveil"
    file_name = "macho_8a5f8146dd29.bin"
    file_type = "macho"
    first_seen = "2026-12-22 01:54:41"
  condition:
    hash.sha256(0, filesize) == "8a5f8146dd29c6471b88ed7d5ad0dc61940a1115a8fe4a5c3c6beb0f938654e6"
}

rule MalwareBazaar_Mirai_095_117972d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "117972d6b62c0ca045858bb06fb31bdefd08643f997470cbd7b55691cab3d67e"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-22 01:52:04"
  condition:
    hash.sha256(0, filesize) == "117972d6b62c0ca045858bb06fb31bdefd08643f997470cbd7b55691cab3d67e"
}

rule MalwareBazaar_Prometei_096_bb645387
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb6453876de06440a62e759f54d253eb4879a07ce7bd7aac2377a76d24cf0846"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-22 01:51:06"
  condition:
    hash.sha256(0, filesize) == "bb6453876de06440a62e759f54d253eb4879a07ce7bd7aac2377a76d24cf0846"
}

rule MalwareBazaar_Mirai_097_afc9b797
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afc9b79779d19feb405c34d77ddb3f845d0078fb518ab9d16cb74b93deae1ab1"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-22 01:50:10"
  condition:
    hash.sha256(0, filesize) == "afc9b79779d19feb405c34d77ddb3f845d0078fb518ab9d16cb74b93deae1ab1"
}

rule MalwareBazaar_Mirai_098_90665ed7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90665ed7a21a3d00953311d4fec792a6a1d401a9e04247425c0b9766c2ac267c"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-22 01:50:07"
  condition:
    hash.sha256(0, filesize) == "90665ed7a21a3d00953311d4fec792a6a1d401a9e04247425c0b9766c2ac267c"
}

rule MalwareBazaar_Mirai_099_fd14d4d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-22 01:50:04"
  condition:
    hash.sha256(0, filesize) == "fd14d4d4304df129e063098e7d5ccd5dfcd35f2ab4a0ad94c2d6d51a4f8f3fdb"
}

rule MalwareBazaar_Foxveil_100_1fd3cd10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1fd3cd10da3603253cb94c1a3a82462c9cdbbb67b91da760ecec2e924399b061"
    family = "Foxveil"
    file_name = "macho_1fd3cd10da36.bin"
    file_type = "macho"
    first_seen = "2026-12-22 01:49:55"
  condition:
    hash.sha256(0, filesize) == "1fd3cd10da3603253cb94c1a3a82462c9cdbbb67b91da760ecec2e924399b061"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
