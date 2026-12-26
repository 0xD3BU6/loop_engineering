# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-26

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 663 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 663 |
| Unique family labels | 14 |
| Unique file types | 8 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 35 |
| unknown | 33 |
| Snowlight | 9 |
| VShell | 5 |
| ConnectWise | 3 |
| SNOWLIGHT | 3 |
| SilentNet | 3 |
| Prometei | 2 |
| SalatStealer | 2 |
| WannaCry | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 55 |
| exe | 17 |
| macho | 11 |
| apk | 6 |
| jar | 6 |
| dll | 2 |
| msi | 2 |
| sh | 1 |

## Per-Sample Analysis

### Sample 1: `623b3e6b11922cd4`

| Field | Value |
|---|---|
| SHA-256 | `623b3e6b11922cd497d557d83f0319e11ded966e9d80bfce8ff79c886d0a27d1` |
| Family label | `unknown` |
| File name | `armv5` |
| File type | `elf` |
| First seen | `2026-12-26 05:56:21` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b42d69d9343f81fe2bcfe33231286a62` |
| SHA-1 | `3feadca4b449ed2160b2e09032adb004f1f4956d` |
| SHA-256 | `623b3e6b11922cd497d557d83f0319e11ded966e9d80bfce8ff79c886d0a27d1` |
| SHA3-384 | `8a167c40e7bd3b6a4a049e26870300e5db674a73b820ea8f5574ddab1b6acd81217ace70a8897f5a67809edc10e192bf` |
| TLSH | `T12B560797B8D24943C4E83677B8BE81C433635EBA9B9752166D05EE383EBE1D80E34714` |
| TELFHASH | `t1ded02b958e5c27cc59e760b50108428586f230bd2730fb185fde721e0c028c2b0ce535` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:7jzyNubj9qUlRhJGdIrOAJC3cb84rqBRS05ECj:nb95l0v4rqnLEs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_623b3e6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "623b3e6b11922cd497d557d83f0319e11ded966e9d80bfce8ff79c886d0a27d1"
    family = "unknown"
    file_name = "armv5"
    file_type = "elf"
    first_seen = "2026-12-26 05:56:21"
  condition:
    hash.sha256(0, filesize) == "623b3e6b11922cd497d557d83f0319e11ded966e9d80bfce8ff79c886d0a27d1"
}
```

### Sample 2: `824fa95e4949da21`

| Field | Value |
|---|---|
| SHA-256 | `824fa95e4949da21377d027a2d666869d90c2cf744d3c2add8a43ed53fe2dc00` |
| Family label | `unknown` |
| File name | `armv6` |
| File type | `elf` |
| First seen | `2026-12-26 05:56:18` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `99a751aa279ca8716138e2401acc00a2` |
| SHA-1 | `3db6efd8874ec3a4f9b3602100cf972470feed8b` |
| SHA-256 | `824fa95e4949da21377d027a2d666869d90c2cf744d3c2add8a43ed53fe2dc00` |
| SHA3-384 | `74ca06feac500312fe67f7a7a8543b45e03b6ad9373bf34dc47fd14f0c5a69b6078886aa749bf2cce9b6521712ae0636` |
| TLSH | `T118560897B8924983C4E43677BCBE81C433631EB99B8652566D05FE383EBE1D90E38714` |
| TELFHASH | `t15be02b46c76d23cc12d38714464442594aa930dc2b20a6a48fdfb3271851444b2dc92a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:r46LR4cOqU5YmPIuBUmCUGhx/atMwVuJG3mE05ER:PLWc/mPIu69hjJG3OER` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_824fa95e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "824fa95e4949da21377d027a2d666869d90c2cf744d3c2add8a43ed53fe2dc00"
    family = "unknown"
    file_name = "armv6"
    file_type = "elf"
    first_seen = "2026-12-26 05:56:18"
  condition:
    hash.sha256(0, filesize) == "824fa95e4949da21377d027a2d666869d90c2cf744d3c2add8a43ed53fe2dc00"
}
```

### Sample 3: `9f986a285364ba55`

| Field | Value |
|---|---|
| SHA-256 | `9f986a285364ba5540d83b5bf84e65dfa0408bd23786a1cac2bb4672c2611c99` |
| Family label | `unknown` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-26 05:56:16` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d837dd511de720dee9777d3db62dbe1d` |
| SHA-1 | `70941ba5090ca72553b264ed3e383b72421e0001` |
| SHA-256 | `9f986a285364ba5540d83b5bf84e65dfa0408bd23786a1cac2bb4672c2611c99` |
| SHA3-384 | `6105365068161bbb74359bfdd058c63ae6467d0227938491209c1060a9d02c875629a6a463ee2e5c742f25c988cc4ac7` |
| TLSH | `T1676607276A1CEB0ED62922380DB1CA94276A1C9541D79517B382F319F9F30BD9D6ECF0` |
| TELFHASH | `t1439002222857540c256408785d2cf301a1e0e83650350818ba481e96c06c416220c464` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:FKeSQ1RodBRUFm8tW89sXk3SVwbKU3eTx7M8SPqcRMsO+HhCGZzoEk5nS9HH4t5Y:rSjCttOMRo3nS9n4jE3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_9f986a28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f986a285364ba5540d83b5bf84e65dfa0408bd23786a1cac2bb4672c2611c99"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-26 05:56:16"
  condition:
    hash.sha256(0, filesize) == "9f986a285364ba5540d83b5bf84e65dfa0408bd23786a1cac2bb4672c2611c99"
}
```

### Sample 4: `af3b2efefd0d7a31`

| Field | Value |
|---|---|
| SHA-256 | `af3b2efefd0d7a31ce7e61e37e1e6ef5640a2ee99dcde0eff1fa63cb09e4e721` |
| Family label | `unknown` |
| File name | `macho_af3b2efefd0d.bin` |
| File type | `macho` |
| First seen | `2026-12-26 05:26:21` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f29a81a0daeee8b4df87689cf58e0b0` |
| SHA-1 | `938b8cd1ff48a4e193a5697c47942aea47cc73c6` |
| SHA-256 | `af3b2efefd0d7a31ce7e61e37e1e6ef5640a2ee99dcde0eff1fa63cb09e4e721` |
| SHA3-384 | `ef7abdc80b421315be8229b58db070ccdce7e90c8fef3198a24d2ff3aceff3279c09977236e707461d8c7729233e6611` |
| TLSH | `T12E0612208A5F60A3E44500336CD94F4686742AB0CF0EEDEA9715B365EE373E7B292577` |
| SSDEEP | `49152:kmrT6CRD6RJBR+qSt4SSZIbE2mgt1wS1za5JVBCayxwKV:kmr0gtP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_af3b2efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af3b2efefd0d7a31ce7e61e37e1e6ef5640a2ee99dcde0eff1fa63cb09e4e721"
    family = "unknown"
    file_name = "macho_af3b2efefd0d.bin"
    file_type = "macho"
    first_seen = "2026-12-26 05:26:21"
  condition:
    hash.sha256(0, filesize) == "af3b2efefd0d7a31ce7e61e37e1e6ef5640a2ee99dcde0eff1fa63cb09e4e721"
}
```

### Sample 5: `70c811bdc998122f`

| Field | Value |
|---|---|
| SHA-256 | `70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0` |
| Family label | `unknown` |
| File name | `70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0.apk` |
| File type | `apk` |
| First seen | `2026-12-26 04:51:19` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce0e57fa590a723c3702e8820ddd71d6` |
| SHA-1 | `50d7c7884b480d783657ac3fba3e4106959eca80` |
| SHA-256 | `70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0` |
| SHA3-384 | `90d597c896a14e22701ba0810313561e9620559d31acfa21fa58e8d125f22fe9ab00a9a2d9972174f69e0f211df41355` |
| TLSH | `T15AB61257FB84997AF4F6833548766322E9079C318B93A6879904323C68F76D41F89ECC` |
| SSDEEP | `196608:GDW1c65TpzyOPJfmpLP1QrMxXqaZNnpeqAA60DNNp7gM3spciBLRwH:GDgT8OPJfaOrIqaPnj60zucGLGH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_70c811bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0"
    family = "unknown"
    file_name = "70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0.apk"
    file_type = "apk"
    first_seen = "2026-12-26 04:51:19"
  condition:
    hash.sha256(0, filesize) == "70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0"
}
```

### Sample 6: `47f8be2d60692932`

| Field | Value |
|---|---|
| SHA-256 | `47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8` |
| Family label | `unknown` |
| File name | `47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8` |
| File type | `sh` |
| First seen | `2026-12-26 04:28:03` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13da687aa0534d95ab934a0c6fb5dbe8` |
| SHA-1 | `6e45187020969e12e51a49cc5ddb96439cd26d0c` |
| SHA-256 | `47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8` |
| SHA3-384 | `93a964d1fdfc6c85fb418f0c6ecba8a78423367e0eeb6649ed124929ae2fef68318a0d706d269a9a10ffd615a1013566` |
| TLSH | `T1F6D156E1F87484207C8505AC6BCC5984F843D8BF59A0378B61DFED70346D98DB678B61` |
| SSDEEP | `96:hgh5WtuRUqFP8Ja7Gs+fkkZWBTytIO1o9JZo14w7Fu7yCZXz:hgY7q18e1kZWBTytL1oFo14qu7yKXz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_47f8be2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8"
    family = "unknown"
    file_name = "47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8"
    file_type = "sh"
    first_seen = "2026-12-26 04:28:03"
  condition:
    hash.sha256(0, filesize) == "47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8"
}
```

### Sample 7: `1f5aea83b9f68204`

| Field | Value |
|---|---|
| SHA-256 | `1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a` |
| Family label | `Mirai` |
| File name | `1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:59` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c456e1c9de5fec84a457c9983abc866` |
| SHA-1 | `6b197dfc3a4a8b906fd8e11f1d94fc787f984fc2` |
| SHA-256 | `1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a` |
| SHA3-384 | `ea0cf0985198d4c93aa63a89521d2abb54a1015854db656beabba9e2f924ddf9e42a6ad7bf777a8b4e25082d08a4a8a5` |
| TLSH | `T166F43A58F840DFA1CAC03976F65D86AC33174BB9D2E7710689254B343BEB86B0B3B645` |
| TELFHASH | `t1fdf097ae9b7e3ee0e7a18292138e65228aae0811730430cb9976156b0c07e4126f1d37` |
| SSDEEP | `12288:X+ru6qS0X3loYW0+pb24dNV9P7Dcjvik8HOpxD1YNJykQ6pbzZl6o:M7Ef4HNVVDcjvipOpx2NZH6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_1f5aea83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a"
    family = "Mirai"
    file_name = "1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:59"
  condition:
    hash.sha256(0, filesize) == "1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a"
}
```

### Sample 8: `616dd65dc95a4efa`

| Field | Value |
|---|---|
| SHA-256 | `616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c` |
| Family label | `Mirai` |
| File name | `616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:55` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `486ed3f51e6350547b5e43f7407d0271` |
| SHA-1 | `e807b4161d2b818219030098afcef7af4da80104` |
| SHA-256 | `616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c` |
| SHA3-384 | `6e6482fc1a1311341c97ccd02de10311c717790c16253e9b5824562ac048502dce9ee9092bb8474c734ecf30a9203577` |
| TLSH | `T151F43B55F840DFA1CAC03976F65D86AC33174BB9C2E7720689254B343BEB86B0B3B645` |
| TELFHASH | `t1e7f09e8dab6217f0c3e483250625e00e80fc1d18372429ea5cad634d0e27e80a4cdc3b` |
| SSDEEP | `12288:hTj/ZehRECnLPS0X3VIDYST87IumGS3//PcjDGjSbCp5hdbZE036pbzZlK:NkdxkFrGS3PcjDGECpNbIH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_616dd65d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c"
    family = "Mirai"
    file_name = "616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:55"
  condition:
    hash.sha256(0, filesize) == "616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c"
}
```

### Sample 9: `84153558fc703c25`

| Field | Value |
|---|---|
| SHA-256 | `84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c` |
| Family label | `Mirai` |
| File name | `84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:50` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42ff4f0cbd5683a3fc440149b703eb9b` |
| SHA-1 | `03c2f8bb42a1639f30c1a6a8b6a11a8455227185` |
| SHA-256 | `84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c` |
| SHA3-384 | `b886af128561efd924906a630856721dfb194f84a55328607e5cd5ef132801cf4991136862854f88757de65469f76308` |
| TLSH | `T156255A273711DF68E315D27009F3CB559A9524B30AF2409AB2BCC3187E6166E2D5FEE8` |
| TELFHASH | `t14351b3ac097817e4a3615c4d49edff37d5a224ef7e162c238a10d86ee729e439d14c1d` |
| SSDEEP | `12288:yLUqo2UiWDK+ia2HQfVDhbe4Qgd9Nmrsk0pjntLBQXoiBpgp/FzNqd4Im:1ida2HGN64Q6NmYXttQXoiBapqdg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_84153558
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c"
    family = "Mirai"
    file_name = "84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:50"
  condition:
    hash.sha256(0, filesize) == "84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c"
}
```

### Sample 10: `212a82ec5875f505`

| Field | Value |
|---|---|
| SHA-256 | `212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34` |
| Family label | `Mirai` |
| File name | `212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:46` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8fa87706ca1e1ba49bc76d8dd9125469` |
| SHA-1 | `bb55775711d8dd98d4c501f7979b812c5bfcb00d` |
| SHA-256 | `212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34` |
| SHA3-384 | `7dd8479285f7a76bc0ecd34de95bc9eb9271b5742b65d81ec3d54e6d13f62ac6b5aadca38cc99d49e53e388533bf4529` |
| TLSH | `T1B4255B07AF405FEBC46FCD304A2EC30714DDE8D756C5A63A72FC4A9DBA5964A4AC3488` |
| SSDEEP | `12288:CN3jUqn6PfnRPZKHTY0LXcyi9Fi0AolBHJBIlJxc5k9l8EcK3WPKAkEg2NPbDKOZ:WytEGhMCBQNzRjYDcfcEhJa9cvVVJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_212a82ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34"
    family = "Mirai"
    file_name = "212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:46"
  condition:
    hash.sha256(0, filesize) == "212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34"
}
```

### Sample 11: `6a43e31b95f094a6`

| Field | Value |
|---|---|
| SHA-256 | `6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd` |
| Family label | `Mirai` |
| File name | `6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:42` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4cde0f1a1c540f31104447d4485570fc` |
| SHA-1 | `1c47fcfb0e3159011a2314bfcbc3ff9d23f4d1e3` |
| SHA-256 | `6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd` |
| SHA3-384 | `ba331f4423cd38bee876f399a97d07d7c1eac1070103ff22a00728af62170df229264046b8e7e6112263879ae450392f` |
| TLSH | `T196255C17E6A370FCC597C134479BCB626A31B46503217EFB51C8DA712E26EE02339B66` |
| TELFHASH | `t14de05bf170642134e3b765ce473ed712d75642018bd1d582c584f6b29d15a515f0d803` |
| SSDEEP | `24576:/SgWpBcP2IFSwDR2EDsps52sZX+kd9ktIIdjGSf+hVwS:qa7bRtDsps52s1+kWdiSGhVf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_6a43e31b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd"
    family = "Mirai"
    file_name = "6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:42"
  condition:
    hash.sha256(0, filesize) == "6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd"
}
```

### Sample 12: `db3b69ecbb8a58c9`

| Field | Value |
|---|---|
| SHA-256 | `db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7` |
| Family label | `Mirai` |
| File name | `db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:38` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `99a8ceb34066dfcadd18250490b868f8` |
| SHA-1 | `2628aaaf158c9f20febe6b8ffcf65d9287a3b265` |
| SHA-256 | `db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7` |
| SHA3-384 | `b297443e12a1eecc35c0201e7d92dcba7c6b5d3bf7443d465933ae3c46ed0cc45d97994847c52a2083a885097fcaff5f` |
| TLSH | `T1F4355CD5E6D3D0F0E56700F01DDFEBEB0A34A7324043DAF6E59C0962B461B825A5A36E` |
| TELFHASH | `t190e08c7b0dbc19a8b3e044028b0b3012dc79ea261850b92280f1005472f5e83af72d78` |
| SSDEEP | `24576:jOYs74PhYRh0h8XvRfihzNS4opdUda5TiyAlEYW0:TPhYRh0hYqVw4hwCW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_db3b69ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7"
    family = "Mirai"
    file_name = "db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:38"
  condition:
    hash.sha256(0, filesize) == "db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7"
}
```

### Sample 13: `54800b128c8d2dc9`

| Field | Value |
|---|---|
| SHA-256 | `54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d` |
| Family label | `Mirai` |
| File name | `54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:33` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd43d05dc62ae7a651d040d9453df3a8` |
| SHA-1 | `1981933d0b43e23c0c9e86a4a75768c83ed53db5` |
| SHA-256 | `54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d` |
| SHA3-384 | `d58c585e9e043752393f58909d52ded6ca44214c219b1e93fe63f3ced703dc779f2c7b7c9446fa7ddb3e6a12190710b8` |
| TLSH | `T1FF253941FF1C0563C9430DF06A3F87D5F3257A5240F89229371EAB672622E769AC739A` |
| SSDEEP | `24576:If4eFYDJ4pSZ76qzbjoyS6Ar1RPEFdCH2ydd:If4eFYqSZ76qzbHS62PEFdCH2md` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_54800b12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d"
    family = "Mirai"
    file_name = "54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:33"
  condition:
    hash.sha256(0, filesize) == "54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d"
}
```

### Sample 14: `0333e42b1096aa3b`

| Field | Value |
|---|---|
| SHA-256 | `0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463` |
| Family label | `Mirai` |
| File name | `0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:30` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e98cb600193710fcb0cda8901d93f1a` |
| SHA-1 | `19ab4eeb3bd415a15d5bdab474475617bc86948d` |
| SHA-256 | `0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463` |
| SHA3-384 | `7a8497195ebf830c1b0f0820aa4204a754d83a56ab68aef31a50665aafb7c256b15098a9597782c10474796429ef7859` |
| TLSH | `T109F43B55F840DFA1CAC03976F65D86AC33174BB9C2E7720689254B343BEB86B0B3B645` |
| TELFHASH | `t1bff02e9e8ed679b4c39585354235701584ad0918271579df9c75865b0c32dc07ad243a` |
| SSDEEP | `12288:fwRPjHcmS0X3J1QbzIR3/Xp2mXG/KQcjmRtDF9zcpyCy+d3pD36pbzZlJ:fsgQsesmXxQcjmRtgpHduH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_014_0333e42b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463"
    family = "Mirai"
    file_name = "0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:30"
  condition:
    hash.sha256(0, filesize) == "0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463"
}
```

### Sample 15: `8727b2159804eda1`

| Field | Value |
|---|---|
| SHA-256 | `8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5` |
| Family label | `unknown` |
| File name | `8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5` |
| File type | `elf` |
| First seen | `2026-12-26 04:27:26` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db9b4cdf038bf5b20a4a9da74acad085` |
| SHA-1 | `58d37486a8a58775fce14ec9f42d8434fae3587d` |
| SHA-256 | `8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5` |
| SHA3-384 | `f72dc299bdb75a5dca5a2c23fbeca97cf10557f1d78f85c6a17355c532b720440ed6332353c4b8048fc45cdeab4c3fed` |
| TLSH | `T19F157E509E0C6426F7CBF0BC8F490AD1702B38BD1B34D16A352B451FD7C5BA966A63B2` |
| SSDEEP | `12288:ezVEoRWEVeYqoOEl4D1W3waR4BNQYiVxEtWj+yI3FAM/vb1kJdUsR2F5iPkNdhTX:e5r3wAG1WtYz3F/1kRRfbYpOf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_8727b215
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5"
    family = "unknown"
    file_name = "8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:26"
  condition:
    hash.sha256(0, filesize) == "8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5"
}
```

### Sample 16: `c0b8e91846727f9f`

| Field | Value |
|---|---|
| SHA-256 | `c0b8e91846727f9f873d422b7201beab0737add8ee866beea4fe9a938664568a` |
| Family label | `unknown` |
| File name | `macho_c0b8e9184672.bin` |
| File type | `macho` |
| First seen | `2026-12-26 04:26:32` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a2d166c4c804394eba8e0b6ef2022c5` |
| SHA-1 | `1e6e6fbe2cbdae2f06bab2c49304b5a7a1281e55` |
| SHA-256 | `c0b8e91846727f9f873d422b7201beab0737add8ee866beea4fe9a938664568a` |
| SHA3-384 | `00e96ee8881883ed9dcb93d68d92a9b41de449e8f8154fd5b8a44fe86a8b5a2a566db6d2715425d176e111a46c557acf` |
| TLSH | `T1D0161240CE5F9126CD9D9173ADCE4B154AB53180CD48CDD6231AA29ACE3A393F3674BB` |
| SSDEEP | `49152:noQ/7W553oIRo0DfAHsHo4SzJOCq/b34wfhTJ88RiYbFiHslI4N:noA73GL4wr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_c0b8e918
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0b8e91846727f9f873d422b7201beab0737add8ee866beea4fe9a938664568a"
    family = "unknown"
    file_name = "macho_c0b8e9184672.bin"
    file_type = "macho"
    first_seen = "2026-12-26 04:26:32"
  condition:
    hash.sha256(0, filesize) == "c0b8e91846727f9f873d422b7201beab0737add8ee866beea4fe9a938664568a"
}
```

### Sample 17: `983b47be9428cec6`

| Field | Value |
|---|---|
| SHA-256 | `983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3` |
| Family label | `unknown` |
| File name | `386` |
| File type | `elf` |
| First seen | `2026-12-26 04:17:57` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f61adc21f42b2b3d02d9396fee260b6` |
| SHA-1 | `131f15fdf020a2a86c13e1cb716a7cf2490f52b0` |
| SHA-256 | `983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3` |
| SHA3-384 | `df61b1560d755b134351de721e820335a49720b2423ed0d278f622927994a4572def47dbcd2edbc572a3431b20000083` |
| TLSH | `T1D6F61858F9CB00F3D8431970246B623F63306E098B3AE9E7D6C47B1AF976761887255E` |
| TELFHASH | `t1362315b3069c94e5a7f08803826f7110cbf2e07766d478f938f57c80dab2e675626979` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `196608:n3bMUeb0BjEikpLoIi4g2KbNsQU3E5HJdERNB5I3xP:rMUe86rKPRw5kP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_983b47be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3"
    family = "unknown"
    file_name = "386"
    file_type = "elf"
    first_seen = "2026-12-26 04:17:57"
  condition:
    hash.sha256(0, filesize) == "983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3"
}
```

### Sample 18: `e898bb9dedc85741`

| Field | Value |
|---|---|
| SHA-256 | `e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e` |
| Family label | `Mirai` |
| File name | `e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e` |
| File type | `elf` |
| First seen | `2026-12-26 04:11:31` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e51ec4f25d574e38e646144bd5205a06` |
| SHA-1 | `9a64b92a6e380f9cf2ddaf7aafec834ac227fa3a` |
| SHA-256 | `e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e` |
| SHA3-384 | `9f00b196f09cddd08c71e119975d628585d314e78cc27b1b1834440654d7d4ae4b5f7f5a91e546ec4ec07174694105aa` |
| TLSH | `T103543A8AFD81AE25D5C1267BFE2F428A331317B8D2EB71129D145F2876CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJM:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_e898bb9d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e"
    family = "Mirai"
    file_name = "e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e"
    file_type = "elf"
    first_seen = "2026-12-26 04:11:31"
  condition:
    hash.sha256(0, filesize) == "e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e"
}
```

### Sample 19: `a9cdf7403c782e21`

| Field | Value |
|---|---|
| SHA-256 | `a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676` |
| Family label | `Mirai` |
| File name | `a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676` |
| File type | `elf` |
| First seen | `2026-12-26 04:11:07` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `84bcb009115c0129681703ae1af5a5a0` |
| SHA-1 | `4810596e378090616ab576bb28294337756d7d3a` |
| SHA-256 | `a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676` |
| SHA3-384 | `1f9fcdfddc3bfdbae2ea037f1e2547354aa1a39faa656dcd480e317f909109b0ca2bf983b8c79332b731f1f4e6f61b0a` |
| TLSH | `T13844298AFD81AF25D5C426BBFE2F428A331317B8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOT:T2s/bW+UmJqBxAuaPRhVabEDSDP99zB1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_a9cdf740
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676"
    family = "Mirai"
    file_name = "a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676"
    file_type = "elf"
    first_seen = "2026-12-26 04:11:07"
  condition:
    hash.sha256(0, filesize) == "a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676"
}
```

### Sample 20: `355c1e9a8c24c3f2`

| Field | Value |
|---|---|
| SHA-256 | `355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956` |
| Family label | `Mirai` |
| File name | `355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956` |
| File type | `elf` |
| First seen | `2026-12-26 04:10:25` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8d9efe60b87170a174818e592997fe5` |
| SHA-1 | `6c53726fc5885d5785031f1d4a48441925162dfe` |
| SHA-256 | `355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956` |
| SHA3-384 | `9ae6930c75285527d1e04bf0329af2284a94e786e7d271e98aebc5c6ed2722f5dd6bc23caa24fa9931dec27f732f8554` |
| TLSH | `T126543A8AFD81AE25D5C1267BFE2F428A331317B8D2EB71129D145F2876CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_355c1e9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956"
    family = "Mirai"
    file_name = "355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956"
    file_type = "elf"
    first_seen = "2026-12-26 04:10:25"
  condition:
    hash.sha256(0, filesize) == "355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956"
}
```

### Sample 21: `05f0be3cedb43f5e`

| Field | Value |
|---|---|
| SHA-256 | `05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e` |
| Family label | `Mirai` |
| File name | `05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e` |
| File type | `elf` |
| First seen | `2026-12-26 04:09:58` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b3be6f9fb543cd641f078f762e29bf7` |
| SHA-1 | `d7a6eee8908f31e69cf55cd534bd03b043bab7c8` |
| SHA-256 | `05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e` |
| SHA3-384 | `4804a5ccdecf16c5f6d334aebe7f511c2a8e96facdb919ef606b0cdb95c3bb5f1d78c038173b2d8985296e2d3d44cf1a` |
| TLSH | `T11B543A8AFD81AE25D5C1267BFE2F428A331317B8D2EB71129D145F2876CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_05f0be3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e"
    family = "Mirai"
    file_name = "05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e"
    file_type = "elf"
    first_seen = "2026-12-26 04:09:58"
  condition:
    hash.sha256(0, filesize) == "05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e"
}
```

### Sample 22: `2c99ddb27c99860e`

| Field | Value |
|---|---|
| SHA-256 | `2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c` |
| Family label | `Mirai` |
| File name | `2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c` |
| File type | `elf` |
| First seen | `2026-12-26 04:09:26` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d3f60d1eeeccddfde4551f524aaed06` |
| SHA-1 | `02af2c565f276c712653350e0e5050a56d3e7a17` |
| SHA-256 | `2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c` |
| SHA3-384 | `8b379fcc5cca1a3d8ab55caec71d6ad762b0ec7763c358f4bde03c16e77c4189362e98556223ace35627c1bcabc9a86f` |
| TLSH | `T112258D2EA2B3B5BCE007C03447DBCAA25535B47522322D7B26C4DA353D6ADE11369B73` |
| TELFHASH | `t1f6c15a304bf67070b5abd611b312f07a997324a667fc39b05626bd94df88f900d9782b` |
| SSDEEP | `12288:TWNMLcRNgpJgBRSeyd9HWaqM7PSsgKIV9FEXNoKwgmYYPnb55kayN6FMGHX:TWNMwRNgpJMRS4RT69ot8Y1xFM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_022_2c99ddb2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c"
    family = "Mirai"
    file_name = "2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c"
    file_type = "elf"
    first_seen = "2026-12-26 04:09:26"
  condition:
    hash.sha256(0, filesize) == "2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c"
}
```

### Sample 23: `d41e9aab66b45157`

| Field | Value |
|---|---|
| SHA-256 | `d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43` |
| Family label | `Mirai` |
| File name | `d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43` |
| File type | `elf` |
| First seen | `2026-12-26 03:39:27` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bd2345ad54e4c238d3333460fb1b73c` |
| SHA-1 | `16e57dcfd5dcf49a2222bfcbb4fac8d7f59a52e6` |
| SHA-256 | `d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43` |
| SHA3-384 | `bb9728427074c0dbbe63b2a19e79f8eb8fad8d0171cb6afd650c91a8a2be9e3be721da48888241466f3d082b4286cc7d` |
| TLSH | `T17B44398AFD80AF25D5C5267BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_d41e9aab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43"
    family = "Mirai"
    file_name = "d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43"
    file_type = "elf"
    first_seen = "2026-12-26 03:39:27"
  condition:
    hash.sha256(0, filesize) == "d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43"
}
```

### Sample 24: `574eaaa229523c19`

| Field | Value |
|---|---|
| SHA-256 | `574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c` |
| Family label | `Mirai` |
| File name | `574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c` |
| File type | `elf` |
| First seen | `2026-12-26 03:38:47` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4611806e0c333b287df0187b6cab6f3` |
| SHA-1 | `f091e7eb8a6b6ec2f34b560f5b3d30ea42642ee2` |
| SHA-256 | `574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c` |
| SHA3-384 | `37a9c990e9afb5f8ed26312898a8251eaa3f77bd82c1e4af94c3b60e36542cb8a97eeef5fd1a50b464589fac645d918c` |
| TLSH | `T1F4041A8AFD81AF5586C5277BFE2E418A331317B8D2EE71129D141F2877CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPE:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZR7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_024_574eaaa2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c"
    family = "Mirai"
    file_name = "574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c"
    file_type = "elf"
    first_seen = "2026-12-26 03:38:47"
  condition:
    hash.sha256(0, filesize) == "574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c"
}
```

### Sample 25: `3548556999cdc5ae`

| Field | Value |
|---|---|
| SHA-256 | `3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064` |
| Family label | `Mirai` |
| File name | `3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064` |
| File type | `elf` |
| First seen | `2026-12-26 03:38:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa7353d4ff4cfd9e16f8e2e7f257c45c` |
| SHA-1 | `a4bc418489f6e25980a758f67f656d5ad34345f5` |
| SHA-256 | `3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064` |
| SHA3-384 | `66ded4e7b9c143cfa66199c0ac044ddaf2453058e52282a8831f42719a77b26e89deda1043e8e7876999cd479b68bf6c` |
| TLSH | `T13C543A8AFD81AE25D5C1267BFE2F428A331317B8D2EB71129D145F2876CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_35485569
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064"
    family = "Mirai"
    file_name = "3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064"
    file_type = "elf"
    first_seen = "2026-12-26 03:38:20"
  condition:
    hash.sha256(0, filesize) == "3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064"
}
```

### Sample 26: `b92481e8b94e6c49`

| Field | Value |
|---|---|
| SHA-256 | `b92481e8b94e6c490b97d4fd49bfc2ac9618f23705ddccafece1b6601b3f8374` |
| Family label | `Snowlight` |
| File name | `b92481e8b94e6c49.bin` |
| File type | `elf` |
| First seen | `2026-12-26 03:24:28` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6229e4c92694631878e0822a5223053d` |
| SHA-1 | `96791f322c47ac134e0b390162519a8dbe1a5f12` |
| SHA-256 | `b92481e8b94e6c490b97d4fd49bfc2ac9618f23705ddccafece1b6601b3f8374` |
| SHA3-384 | `eaed264798deb35cf5294004325e8a577cb495d13b8b33a32476e754973f0ea6fc14957299208c8fb2ba8defb68abb79` |
| TLSH | `T12E122E47A2D0CE3FC8D953384467122472B794BADF629713064915B63E427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ym0+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1Ym1hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_026_b92481e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b92481e8b94e6c490b97d4fd49bfc2ac9618f23705ddccafece1b6601b3f8374"
    family = "Snowlight"
    file_name = "b92481e8b94e6c49.bin"
    file_type = "elf"
    first_seen = "2026-12-26 03:24:28"
  condition:
    hash.sha256(0, filesize) == "b92481e8b94e6c490b97d4fd49bfc2ac9618f23705ddccafece1b6601b3f8374"
}
```

### Sample 27: `6fd31c111df6d9f8`

| Field | Value |
|---|---|
| SHA-256 | `6fd31c111df6d9f87084541bdd110ffba52a5739c2a86ff0ec4126536a25bb13` |
| Family label | `unknown` |
| File name | `6fd31c111df6d9f8.bin` |
| File type | `elf` |
| First seen | `2026-12-26 03:24:19` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc5f7a6921b870ad5bbff80c9491faa2` |
| SHA-1 | `585328660f38c588980b84b4dadd0ef7874bea31` |
| SHA-256 | `6fd31c111df6d9f87084541bdd110ffba52a5739c2a86ff0ec4126536a25bb13` |
| SHA3-384 | `5496154c9fe90d7b9301efa03af693ca386ded8bb046b08568c2b68b6f1dd74122164e6c0c8cb15c17fa570edbed5879` |
| TLSH | `T11522EC17F3E5DDFFC8AA577409A712703223C836DB428783680C46547FAB29E6EA6744` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOrtsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxrtsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_6fd31c11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6fd31c111df6d9f87084541bdd110ffba52a5739c2a86ff0ec4126536a25bb13"
    family = "unknown"
    file_name = "6fd31c111df6d9f8.bin"
    file_type = "elf"
    first_seen = "2026-12-26 03:24:19"
  condition:
    hash.sha256(0, filesize) == "6fd31c111df6d9f87084541bdd110ffba52a5739c2a86ff0ec4126536a25bb13"
}
```

### Sample 28: `7b8749dd344ddf31`

| Field | Value |
|---|---|
| SHA-256 | `7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3` |
| Family label | `WannaCry` |
| File name | `7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3` |
| File type | `dll` |
| First seen | `2026-12-26 03:19:51` |
| Reporter | `threatobserver` |
| Tags | `dll, exe, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48873aa5ecae0c477169eacd4f7f120a` |
| SHA-1 | `bde076efc39dd693d2c6e26345f8b74259af3362` |
| SHA-256 | `7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3` |
| SHA3-384 | `1c6adae43bb060f0f8504bed07436c858e985c250a02f444695c529c4047f40732a8f9882d88db053821b0cf83dd8cfb` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T1B336122772ACD1BCC016413590A74A7AE7B2BC6A567D9B0F8B948E510E13354FBB4F07` |
| SSDEEP | `12288:T1bLgmluCYQhMbaIMu7L5NVErCA4z2g6rTcbvz6SdSNs:RbLguqQhfdmMSirYbr6SA` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_028_7b8749dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3"
    family = "WannaCry"
    file_name = "7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3"
    file_type = "dll"
    first_seen = "2026-12-26 03:19:51"
  condition:
    hash.sha256(0, filesize) == "7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3"
}
```

### Sample 29: `e67581fb4f81b18c`

| Field | Value |
|---|---|
| SHA-256 | `e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648` |
| Family label | `ConnectWise` |
| File name | `e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:19:35` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `85f00f88912c501bfa7b1f73589aeff4` |
| SHA-1 | `088f47595ca4e0ee2f3907f5a1ce67db5d6e9e36` |
| SHA-256 | `e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648` |
| SHA3-384 | `129f1c15bcbb5eb2873331ae34205c6ac166d98dfd3815b98865f959e7992e9d0b61a00fb29101a79f6951ecfb51458e` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T105D61211B3EA44B5D2BB0A38D87A92659632BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:9GYfefP6T8f9haWTmKqssjNT8f9haET8f9harT8f9hak:91K9hasm9ssxK9haEK9harK9hak` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_029_e67581fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648"
    family = "ConnectWise"
    file_name = "e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:19:35"
  condition:
    hash.sha256(0, filesize) == "e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648"
}
```

### Sample 30: `0a1ca7adc9e351b0`

| Field | Value |
|---|---|
| SHA-256 | `0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583` |
| Family label | `Snowlight` |
| File name | `0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:19:24` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4839bc2a16d6a2d2f5fb642339564fa9` |
| SHA-1 | `ffcd6b29f4c4a6957fe249f0702283dcb931985b` |
| SHA-256 | `0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583` |
| SHA3-384 | `4d81debe2553740dfdb77e3fe92d464a3b4be4cef0b486986e40bcb46007f779af9e1ac797f2f71f9246daf111c4affb` |
| TLSH | `T195122F47A2D0CE3FC8D953384467122472B794BADF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8Ym9+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHVZMWT1YmwhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_030_0a1ca7ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583"
    family = "Snowlight"
    file_name = "0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:19:24"
  condition:
    hash.sha256(0, filesize) == "0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583"
}
```

### Sample 31: `c8e4c013dc3bd0d5`

| Field | Value |
|---|---|
| SHA-256 | `c8e4c013dc3bd0d5e6e7ab4178ab0d55e02821b73c5ff505b02af944f792bb98` |
| Family label | `unknown` |
| File name | `macho_c8e4c013dc3b.bin` |
| File type | `macho` |
| First seen | `2026-12-26 03:16:09` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a42f43662cd36798eac85a72a317fba` |
| SHA-1 | `bdb40398e291e4250b8970721d4bb3192bc96790` |
| SHA-256 | `c8e4c013dc3bd0d5e6e7ab4178ab0d55e02821b73c5ff505b02af944f792bb98` |
| SHA3-384 | `31acd99dd8b3ed49c2ecc7e21714b3334cb93d100b8b2c385339f0824de4976c957356a90fc94be111caa9af3a052d1c` |
| TLSH | `T13D16122027AB6275E445073C280D0FDA58A577F1480DB9F76B60D6AD3C37AD3299AF32` |
| SSDEEP | `49152:1gGq+exufIGa57dkAnhaEX7yoydc7jlgOoTsUAtCjQnW56fyaQF7bwIJhKH657SU:1gGMjlb6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_c8e4c013
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8e4c013dc3bd0d5e6e7ab4178ab0d55e02821b73c5ff505b02af944f792bb98"
    family = "unknown"
    file_name = "macho_c8e4c013dc3b.bin"
    file_type = "macho"
    first_seen = "2026-12-26 03:16:09"
  condition:
    hash.sha256(0, filesize) == "c8e4c013dc3bd0d5e6e7ab4178ab0d55e02821b73c5ff505b02af944f792bb98"
}
```

### Sample 32: `c8901ac44de429a4`

| Field | Value |
|---|---|
| SHA-256 | `c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7` |
| Family label | `Snowlight` |
| File name | `c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:08:29` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4fe0e6e505a08e8f1b6aa55c95f5a820` |
| SHA-1 | `ad464225c10221eb679755bd8dd281b730e05989` |
| SHA-256 | `c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7` |
| SHA3-384 | `36c7e5e71226cb8313aae22d85f671ddec1553beba19139f16e976c6575eefad03cd1dac8754aa9ea27968f500f4fb3f` |
| TLSH | `T147E17117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37Jheuhiq5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhAkZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_032_c8901ac4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7"
    family = "Snowlight"
    file_name = "c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:08:29"
  condition:
    hash.sha256(0, filesize) == "c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7"
}
```

### Sample 33: `fc606b6a78b3aefc`

| Field | Value |
|---|---|
| SHA-256 | `fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa` |
| Family label | `Snowlight` |
| File name | `fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:08:24` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62685a103d81ac5c976adb09e246ca16` |
| SHA-1 | `a031d59d2f925652c76c7b47efa38c0e1779301f` |
| SHA-256 | `fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa` |
| SHA3-384 | `7169c19967bb37e13abefd77b73ecaafdf6d0f97dec962692f1d8e0156409ab2e620322ae25eb5714a6749778f2c67b5` |
| TLSH | `T1E2123047A2D0CE3FC8E953384867122472B794BEDF629713064815B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8Ym2+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHVZMWT1YmrhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_033_fc606b6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa"
    family = "Snowlight"
    file_name = "fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:08:24"
  condition:
    hash.sha256(0, filesize) == "fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa"
}
```

### Sample 34: `1f35fa407ef66df9`

| Field | Value |
|---|---|
| SHA-256 | `1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6` |
| Family label | `unknown` |
| File name | `1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:08:17` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd8f40f35f297e4cb072cc95b853d71e` |
| SHA-1 | `661fbfa08be7030d71cb601ff86197fc5624a0a2` |
| SHA-256 | `1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6` |
| SHA3-384 | `6222782e26fa2bae4801bb91993a2cd8d09baaacaa668ff02651c2f0f7a625e06f2b9f629fc3f23cb14e184267b4688a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D2D3D49C766472EFC967C472DEA82D64EA5074BB831B4203946716EDEE0C89BDF140F2` |
| SSDEEP | `3072:gdBqoRGKjAAhyhlBZXrdh+g60Rb+mj5LZFYh:HoZjAAK/ZXrv60Rb+mj5LZF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_1f35fa40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6"
    family = "unknown"
    file_name = "1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:08:17"
  condition:
    hash.sha256(0, filesize) == "1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6"
}
```

### Sample 35: `de57cd96350d4118`

| Field | Value |
|---|---|
| SHA-256 | `de57cd96350d4118ef3cdb7023b922703179e7a27c6b6d61f92e8ed2bf003b35` |
| Family label | `unknown` |
| File name | `stage3_de57cd96.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:08:02` |
| Reporter | `amirulcyber` |
| Tags | `exe, MopsStealer, RedHive, stealer, sync-localhost, unpacked` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6bf27dbb89ce73032bc7e41a99b9c5d` |
| SHA-1 | `b9b40dcb5081f9eed94adc8b7be766878bb9a16f` |
| SHA-256 | `de57cd96350d4118ef3cdb7023b922703179e7a27c6b6d61f92e8ed2bf003b35` |
| SHA3-384 | `ac381a6f510d7c71c3e2905f1e8d48e69b70b93ab89347e0592cdf6c6fdb2b400c49b218a40206ff5a6f0660b60f9287` |
| IMPHASH | `c92876938a24147249333e258957d0c4` |
| TLSH | `T110E4A469D2B27485FD338039AB865207B77DFEE28571F67211258E003BA9177358EB0B` |
| SSDEEP | `12288:KO1+Dqu1W4GT35cW7IetRIAZg/K2HAO4HErS:TkDqu8JnNtRIAZg/K2HAO4HErS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_de57cd96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de57cd96350d4118ef3cdb7023b922703179e7a27c6b6d61f92e8ed2bf003b35"
    family = "unknown"
    file_name = "stage3_de57cd96.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:08:02"
  condition:
    hash.sha256(0, filesize) == "de57cd96350d4118ef3cdb7023b922703179e7a27c6b6d61f92e8ed2bf003b35"
}
```

### Sample 36: `f835ebf087ffee6e`

| Field | Value |
|---|---|
| SHA-256 | `f835ebf087ffee6ed27f1e393dae69418eb9ca5920cde9e19b81ccc2b7cd2b56` |
| Family label | `unknown` |
| File name | `Setup_f835ebf0.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:07:49` |
| Reporter | `amirulcyber` |
| Tags | `crypter, exe, github, MopsStealer, RedHive, sync-localhost` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63c57e0ab423c01d883be0ff845c6a21` |
| SHA-1 | `29ab1c7f2c62315795550ed7cfac0c05fd0bce5a` |
| SHA-256 | `f835ebf087ffee6ed27f1e393dae69418eb9ca5920cde9e19b81ccc2b7cd2b56` |
| SHA3-384 | `d30a40b2038f996ec3487b52b876b48b64f350dbdceb37a07bae5ecc6c257b0c904633a4976b0c833f40c2674a38233b` |
| IMPHASH | `0d194422ccac7ad30899afe05e6e694a` |
| TLSH | `T1C0D60213B0486E4ADE59019F9EE8AF4239F6E37E81D6B6A1B1F3F124198359D480C17F` |
| SSDEEP | `49152:2FJlqTLfwf65psmEvBdvC0lCYHJU/7rkYZTApgBWG9gKUKH/RXR5RnBbqnj0K4Ku:W8MKGK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_f835ebf0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f835ebf087ffee6ed27f1e393dae69418eb9ca5920cde9e19b81ccc2b7cd2b56"
    family = "unknown"
    file_name = "Setup_f835ebf0.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:07:49"
  condition:
    hash.sha256(0, filesize) == "f835ebf087ffee6ed27f1e393dae69418eb9ca5920cde9e19b81ccc2b7cd2b56"
}
```

### Sample 37: `a446fb3dc0700e10`

| Field | Value |
|---|---|
| SHA-256 | `a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116` |
| Family label | `VShell` |
| File name | `a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:06:48` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94e4eab9d408002e940bfa2f01db3b6c` |
| SHA-1 | `bca695c261edd845fc581e98e5e7b3b0845d25cd` |
| SHA-256 | `a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116` |
| SHA3-384 | `7ad7ca28ef88f5cb5c6d9ecbe691776f561081f4fc4268f65c81732c901ab2af6b7fef1b56695cc74a2f0b8b073f2474` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T18D71B541605456F2D94DA37F8587B8A6FD4FB248A2D80B0F0398D81A2F760BBB0DD613` |
| SSDEEP | `48:6IZUBQYxZul2EywS6D6ZRjk7QLzgzIzQz4zAzo157D9N9XM/geu3ahr0/x:2BQMZ7EywS6D6Zp++D9vXeg` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_037_a446fb3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116"
    family = "VShell"
    file_name = "a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:06:48"
  condition:
    hash.sha256(0, filesize) == "a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116"
}
```

### Sample 38: `216da9f6cefeb03a`

| Field | Value |
|---|---|
| SHA-256 | `216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46` |
| Family label | `VShell` |
| File name | `216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:06:43` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2dc16cb8bdbb047714faef6af7246e04` |
| SHA-1 | `914602620291debf84402b4fa7d8c0b73094841c` |
| SHA-256 | `216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46` |
| SHA3-384 | `83974621b11fde9af54a1c30d3775c87a7f442b10a921de3eef6caca4cb96f7002b92c2cfb8e9e43258d7afc16562086` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1C991C64170B999E7E85D81BB4D0FB8A0B91D740A41C483A74338A5993E3957BF57CB0E` |
| SSDEEP | `48:6IIF9BlQaexFgZS7An0cF5uduvxRxUjbON9XM/ge93ahr0/:y9BOaMQ70cF50uDxUOvXeg` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_038_216da9f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46"
    family = "VShell"
    file_name = "216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:06:43"
  condition:
    hash.sha256(0, filesize) == "216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46"
}
```

### Sample 39: `bbeb8167b519b911`

| Field | Value |
|---|---|
| SHA-256 | `bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75` |
| Family label | `Snowlight` |
| File name | `bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:04:18` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0e42ad82fa03d7d2782dde312b1f4fc` |
| SHA-1 | `66cb5810272ea50f31fa1d858ca73703a7f9bf3f` |
| SHA-256 | `bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75` |
| SHA3-384 | `53f71687222f672ef8a5918df6000932b024ab8a0f43c46a445e096675aa6abf2b95962bb4ccad656c5e6a12101e5207` |
| TLSH | `T1DCE17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C996D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3vJheuhilqd5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbfJhAYZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_039_bbeb8167
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75"
    family = "Snowlight"
    file_name = "bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:04:18"
  condition:
    hash.sha256(0, filesize) == "bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75"
}
```

### Sample 40: `957ab5d9cbc34c0a`

| Field | Value |
|---|---|
| SHA-256 | `957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0` |
| Family label | `SNOWLIGHT` |
| File name | `957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0.bin` |
| File type | `macho` |
| First seen | `2026-12-26 03:04:14` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb0af1b6a3ea35b37e1e94c7d1ed7980` |
| SHA-1 | `c7b9fd497ce3102a8ad5e35b10cd3e70daad61d9` |
| SHA-256 | `957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0` |
| SHA3-384 | `d0d9aad5a9a5eb6ba561edbe77476cdb5e0fd5cb871e0f751baa6901ca7445475e49b86b75948a2326d94662d04a527b` |
| TLSH | `T139E24F436B5C5929D05D83B922FB5B576609F9A009D45B432F50DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEn5DbDP67li97WsCSwYjqclS06W1YbqclSl:GI2n5DbDyEwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_040_957ab5d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0"
    family = "SNOWLIGHT"
    file_name = "957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0.bin"
    file_type = "macho"
    first_seen = "2026-12-26 03:04:14"
  condition:
    hash.sha256(0, filesize) == "957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0"
}
```

### Sample 41: `7c4d37ea843b7bb0`

| Field | Value |
|---|---|
| SHA-256 | `7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376` |
| Family label | `Snowlight` |
| File name | `7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:04:09` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8e2fccfed244b6a9beae3cfe83aadb0` |
| SHA-1 | `a52bd8da34910efdbc344a532fb2b91a0707da18` |
| SHA-256 | `7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376` |
| SHA3-384 | `6e07a061e94f0d841f6210a6feb34256b1057b8431c465bc9b6950f111cad87f9242e5bf251d4559031af2d3a80aa867` |
| TLSH | `T1F2E16207E2D5CD72D8CD133847935749213AC86EAB83EF03650C1999EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFS146Pwz7cSym4S2ofahbpZiQ:fsue7c9JIFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_041_7c4d37ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376"
    family = "Snowlight"
    file_name = "7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:04:09"
  condition:
    hash.sha256(0, filesize) == "7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376"
}
```

### Sample 42: `1eafd481ceb558a4`

| Field | Value |
|---|---|
| SHA-256 | `1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484` |
| Family label | `SNOWLIGHT` |
| File name | `1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484.bin` |
| File type | `macho` |
| First seen | `2026-12-26 03:03:23` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f4944bf11bdf4baac1a309da9370bc7` |
| SHA-1 | `3122bdaea3f8bdaf0a29cd887f4291ea1fa13635` |
| SHA-256 | `1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484` |
| SHA3-384 | `eedde6f6c9b28b168643acf67c961251e443ae1eaaffab84c9cdb0e22594583d7d959450dce3cf52c271d29a2de9d90a` |
| TLSH | `T1A0F263239B1C5922C49C623C42BF6742A23AF1A145D677774B00872DAFCA3C5BDE5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7nH94z1dgngS6BndngN/4B0:RUdp8j3jvpWK7H9MdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_042_1eafd481
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484"
    family = "SNOWLIGHT"
    file_name = "1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484.bin"
    file_type = "macho"
    first_seen = "2026-12-26 03:03:23"
  condition:
    hash.sha256(0, filesize) == "1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484"
}
```

### Sample 43: `9bd8a852a44e9d7e`

| Field | Value |
|---|---|
| SHA-256 | `9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359` |
| Family label | `Mirai` |
| File name | `9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:03:18` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2f72626ae2ecae737731f9a52ad10bb0` |
| SHA-1 | `60361585148b4fcf59c0a8d737c13d64f49fd99a` |
| SHA-256 | `9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359` |
| SHA3-384 | `1500a8cf66167811150d03f4f78ce744610eb5fa8516f7ecf762b6bd16a29a50dabef8a2aeb1ed96de287fbad7b0609e` |
| TLSH | `T1BC221D27F3D4DDFFC8AA5335899303703223C83ADB828383691C56593F9A29D1E65B84` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:M7obxnzM5qu7ZVqMOYx+sAz9lmWIy/q1f7q1aiBINQ2yMBxTlnbuXI:M0xi7ZeS+sAz9sg+fagQ23jTl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_9bd8a852
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359"
    family = "Mirai"
    file_name = "9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:03:18"
  condition:
    hash.sha256(0, filesize) == "9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359"
}
```

### Sample 44: `f5a4d29dcc9ca60b`

| Field | Value |
|---|---|
| SHA-256 | `f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc` |
| Family label | `Snowlight` |
| File name | `f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:03:12` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0f098e972293f4a18f632e172768c7d3` |
| SHA-1 | `5b8b1f724cc382d92586d2458777a59afbf9ab2c` |
| SHA-256 | `f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc` |
| SHA3-384 | `30db59c1b5442da01ddcb3a4c7c695ee046e22f95e5a92a73aeede69f57fb2ac4c557cf16e7e15fc13fb19db3d77eddf` |
| TLSH | `T12A123047A2D0CE3FC8D953384467122472B794BEDF629713064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS67H5ML09V1J9G8YmD+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHsZMWT1YmyhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_044_f5a4d29d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc"
    family = "Snowlight"
    file_name = "f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:03:12"
  condition:
    hash.sha256(0, filesize) == "f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc"
}
```

### Sample 45: `475d9d29fb6ca96e`

| Field | Value |
|---|---|
| SHA-256 | `475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4` |
| Family label | `VShell` |
| File name | `475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4.exe` |
| File type | `exe` |
| First seen | `2026-12-26 03:03:08` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35fe4ce1ddd0429031e943b92d321296` |
| SHA-1 | `f387810d88272ff2c81add2c6cb4b959bc57c2f8` |
| SHA-256 | `475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4` |
| SHA3-384 | `28e788e9bd84ba8be331904157b6347c8e188e31da87b5e80126386255109159e9bb5dbc025144faeac54be6cedbbdf7` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T12D716188F3175EF1E42C86F800D3A564C059ABB8C150BF4D5E60381D3C210BA255EF97` |
| SSDEEP | `48:6Icwm0Act2WtwJ8zrD7TLjpSpc1ZsSYr8XxhxhwcRaK:4jbctxeSNSYp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_045_475d9d29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4"
    family = "VShell"
    file_name = "475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:03:08"
  condition:
    hash.sha256(0, filesize) == "475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4"
}
```

### Sample 46: `d494aa553f1f95d3`

| Field | Value |
|---|---|
| SHA-256 | `d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51` |
| Family label | `Snowlight` |
| File name | `d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51.elf` |
| File type | `elf` |
| First seen | `2026-12-26 03:01:38` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8febea74efd2751a0e9123776458e32b` |
| SHA-1 | `367ef200879792590a195f396ec3453816028eaf` |
| SHA-256 | `d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51` |
| SHA3-384 | `2b398054d56a735d140973cfcd59d1dd20e89fa75df7bdd150137c3f5e836e8c66499936392d1cde156571155b2c383f` |
| TLSH | `T145123047A2D0CE3FC8D953384467122472B794BEDF629713064915B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS62H5ML09V1J9G8YmF+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHRZMWT1YmYhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_046_d494aa55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51"
    family = "Snowlight"
    file_name = "d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:01:38"
  condition:
    hash.sha256(0, filesize) == "d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51"
}
```

### Sample 47: `9b69de0c5aea9038`

| Field | Value |
|---|---|
| SHA-256 | `9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b` |
| Family label | `Mirai` |
| File name | `9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b.elf` |
| File type | `elf` |
| First seen | `2026-12-26 02:59:09` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e97d10e107a0daba6ce0ca4f1724cf8` |
| SHA-1 | `780a7af2ccf09a6f07dee6c4aed0434c4f69e57e` |
| SHA-256 | `9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b` |
| SHA3-384 | `a951998f144e809b04d156187e4b7ccec6c7b8d2879a78a81333f7c61cb1fc1dc0b8a8270459be409e0d2592f01c6284` |
| TLSH | `T10BF13356BAEBCD73CCAD233907678714337588D2AB42AB13511C08752D835ECAD76BD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtWWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7W4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_9b69de0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b"
    family = "Mirai"
    file_name = "9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:59:09"
  condition:
    hash.sha256(0, filesize) == "9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b"
}
```

### Sample 48: `1b634264c62a7e55`

| Field | Value |
|---|---|
| SHA-256 | `1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a` |
| Family label | `VShell` |
| File name | `1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:58:27` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a288cd1ddc59ff62ddf72acca46fcd9b` |
| SHA-1 | `0051d3e771505aa96a01ce2ecf7db35796211ff8` |
| SHA-256 | `1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a` |
| SHA3-384 | `76a8bab0a3ec9c6fe5cfeed2b47a1377c5d0541647fa1c9a6926dd382aeaf93019c2c5ee97ef373e02493714e80b369c` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T17991A5C5F75BE6B2EC1C07F500A379A4C4682E1882BD9B464FE16F1C3C111AA3C2EA52` |
| SSDEEP | `48:6I7lwe77Ua08S/bJdSR1Ig9TPe1YpV1ZsSZIXxhxhwcRaK:Pl13t09/lq1Ig9T2Enwp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_048_1b634264
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a"
    family = "VShell"
    file_name = "1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:58:27"
  condition:
    hash.sha256(0, filesize) == "1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a"
}
```

### Sample 49: `b51823ce14da5d0c`

| Field | Value |
|---|---|
| SHA-256 | `b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d` |
| Family label | `Mirai` |
| File name | `b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d.elf` |
| File type | `elf` |
| First seen | `2026-12-26 02:58:22` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19c09dba46d8fae5127abf3488c53805` |
| SHA-1 | `e64d023a1d91acbb69d65b6357ccbc55a7b78aad` |
| SHA-256 | `b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d` |
| SHA3-384 | `2763481535ed8f347660b04a2c4e43d587adff8ab5f0d1cbb6cf092f435b59ce04e52bf36b0df67c8f5ab0ace370fd34` |
| TLSH | `T14AF13356BAEBCD73CCAD233907678714337588D2AB42AB13511C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtJWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7F4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_b51823ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d"
    family = "Mirai"
    file_name = "b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:58:22"
  condition:
    hash.sha256(0, filesize) == "b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d"
}
```

### Sample 50: `abbadb5f663b1f69`

| Field | Value |
|---|---|
| SHA-256 | `abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98` |
| Family label | `unknown` |
| File name | `abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98.elf` |
| File type | `elf` |
| First seen | `2026-12-26 02:58:17` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1cc003f98e2bd01f7ed68987329cd81` |
| SHA-1 | `aa084b1663deb2756240b0310cb23cca393cfd9f` |
| SHA-256 | `abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98` |
| SHA3-384 | `e1494dec7c19405b2c59fad297f0583ab5ac603c26d312e2d2480cd0b6a4efac9e50c08c1e8e0cc3fe2ded3a5d89d55b` |
| TLSH | `T174E134827ED6CE3BCCA9627A1673C6203372C551AB435B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsTOLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvPg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_abbadb5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98"
    family = "unknown"
    file_name = "abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:58:17"
  condition:
    hash.sha256(0, filesize) == "abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98"
}
```

### Sample 51: `66a821aea1d86a86`

| Field | Value |
|---|---|
| SHA-256 | `66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0` |
| Family label | `unknown` |
| File name | `66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0.elf` |
| File type | `elf` |
| First seen | `2026-12-26 02:58:13` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fe026bbea98b62c4a80e797d5d92a176` |
| SHA-1 | `5b43e1a0cdb4cf746558d652e3fba19a7cf28536` |
| SHA-256 | `66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0` |
| SHA3-384 | `8c099102454affc75a93d74b34799a35f414a7860103aba85d0a33d6dbbe7d3b6fd9ee0b3e827f3078ba8e924c166ab6` |
| TLSH | `T1EDE14482BDD6CE3BCCA9627A1673C6243372C951AB439B07210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsdLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvog/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_66a821ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0"
    family = "unknown"
    file_name = "66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:58:13"
  condition:
    hash.sha256(0, filesize) == "66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0"
}
```

### Sample 52: `db800d1f26800f0d`

| Field | Value |
|---|---|
| SHA-256 | `db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd` |
| Family label | `SNOWLIGHT` |
| File name | `db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd.bin` |
| File type | `macho` |
| First seen | `2026-12-26 02:58:08` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d48ca0736516ad9f90786c89baa331ab` |
| SHA-1 | `cf533b4dcd7dfbbe6bde39e751c8d6fa4a162e36` |
| SHA-256 | `db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd` |
| SHA3-384 | `ad9b1cd3d7c404119655618c72e1c36aeab4a614018fbd4ace735303e9042fa87eea8242a89a4380860d7604f2b214f7` |
| TLSH | `T109E24E43675C5929D05D83BE62FB1B976609F8A009E45B432F50DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEe5DbDP67li97WsCFwYjqclS06W1YbqclSl:GI2e5DbDy7wYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_052_db800d1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd"
    family = "SNOWLIGHT"
    file_name = "db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd.bin"
    file_type = "macho"
    first_seen = "2026-12-26 02:58:08"
  condition:
    hash.sha256(0, filesize) == "db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd"
}
```

### Sample 53: `ba0387ee8c064ff5`

| Field | Value |
|---|---|
| SHA-256 | `ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c` |
| Family label | `unknown` |
| File name | `ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c.elf` |
| File type | `elf` |
| First seen | `2026-12-26 02:57:25` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4fd20b801d70da7b02c1009bded8608` |
| SHA-1 | `9045d1fc1761db33340ffe44aad306bf4dae18f6` |
| SHA-256 | `ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c` |
| SHA3-384 | `d1399db0fe5711d5356b9d4d62758f37b44987c2c48c82d75ef8e4bf8683be567c89721148fcbfd68872a6bf22f0860b` |
| TLSH | `T11A22EC17F3E5DDFFC8AA577409A712703223C836DB428783680C56543FAB29E6EA5784` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOkOJtsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxRtsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_ba0387ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c"
    family = "unknown"
    file_name = "ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:57:25"
  condition:
    hash.sha256(0, filesize) == "ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c"
}
```

### Sample 54: `17361f900458cb2f`

| Field | Value |
|---|---|
| SHA-256 | `17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9` |
| Family label | `unknown` |
| File name | `17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:57:20` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d35af30cc5e69d59dc0dfb6336edcfe6` |
| SHA-1 | `c237240b92d9111c746c8c2ec44dc7d053d6993c` |
| SHA-256 | `17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9` |
| SHA3-384 | `9284bc3e881de9cdde25bcaede1628b2c7f19970a4c2d956fc021df33fdb8d12589d0e18c80462c7bd5ee2ba182367f8` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D194F1B9D5B0112AD35701FB406F42047DD4E10BF84348987F9DE2253FA6536EAAE6EC` |
| SSDEEP | `6144:f7EAwNj578E4eMZptl7k/iwmZGgnkNT+fom/X2rb3bTzyGIBcXsWxCemOCf/nVP:fgAMJVwptAiwhpGT/mHbTZEeBCHn` |
| ICON-DHASH | `c4323b23235aac70` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_17361f90
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9"
    family = "unknown"
    file_name = "17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:57:20"
  condition:
    hash.sha256(0, filesize) == "17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9"
}
```

### Sample 55: `1f54675c00b552c1`

| Field | Value |
|---|---|
| SHA-256 | `1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445` |
| Family label | `VShell` |
| File name | `1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:57:15` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `80c609ab686a143e1d16207579faf286` |
| SHA-1 | `36941befe72d4b9b033ec8d5b392ac2e52e409ff` |
| SHA-256 | `1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445` |
| SHA3-384 | `920e0d7f8fc54b76559b845773cb11ca2f54b696d51dd1eb16753a902c78e46c79e343ba5140e676b477b716c629e7fa` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1FD71B54160541AF2D98DE37FC587B899FD4EB248A2C84B0B4398981A3F7547BB0D9613` |
| SSDEEP | `48:6IZUBQYxZul2EywS6DXay8jk7QLzgzIzQz4zAzo157D9N9XM/geu3ahr0/x:2BQMZ7EywS6DhG++D9vXeg` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_055_1f54675c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445"
    family = "VShell"
    file_name = "1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:57:15"
  condition:
    hash.sha256(0, filesize) == "1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445"
}
```

### Sample 56: `b63b97264d3d11a7`

| Field | Value |
|---|---|
| SHA-256 | `b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69` |
| Family label | `unknown` |
| File name | `b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:57:10` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce6b6485206083b259634f1a637fa159` |
| SHA-1 | `7e164fe349d79d17b3cda51a911bef972051d186` |
| SHA-256 | `b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69` |
| SHA3-384 | `80daa0140c3049e30e115a3d83e6a48582ad4cd05d4a925da2858026d4993bb8d4d7b8b97ae41538cdfbfc166bb7e121` |
| IMPHASH | `6095f060cda6a52e5c138f24ed35a926` |
| TLSH | `T14334250810DB9658D2471B781C984630A593FA6CE7B363DCB41EE9362F1F8D66B2D933` |
| SSDEEP | `1536:/dr2LGeVytQZjkZxaK9qGuifcBsqArTdEuuUt9u95QAuIUXTTev9G:/dCLlVbZgaKKiPjduUzz3/aG` |
| ICON-DHASH | `d4ba9ac8e4378af4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_b63b9726
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69"
    family = "unknown"
    file_name = "b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:57:10"
  condition:
    hash.sha256(0, filesize) == "b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69"
}
```

### Sample 57: `e7b8366544054b3f`

| Field | Value |
|---|---|
| SHA-256 | `e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c` |
| Family label | `unknown` |
| File name | `e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c` |
| File type | `apk` |
| First seen | `2026-12-26 02:55:29` |
| Reporter | `chka` |
| Tags | `apk, archive, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5df8f9fe8d7a701187dabba972828da` |
| SHA-1 | `23126adfbb5f9f322703aa00fc84447179a44218` |
| SHA-256 | `e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c` |
| SHA3-384 | `6bcac96d6b3b08035e56ceaec3fd7d0dd18d111d7e55f2e0bfd39eb1e1312392f206320985f7b577caa3226b88ddf3b6` |
| TLSH | `T1A953019B40B03598E4D3CDBE786EB5C7C52CA0DE4EC60783A8E49E79E1C6562377C624` |
| SSDEEP | `1536:GL0FkTta/AWI3fz0aVoe7AGEXJyOeym7GS+uRN/axHWrIa:Ggkpa2vz7R8G8J3TS+uR5axHW8a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_e7b83665
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c"
    family = "unknown"
    file_name = "e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c"
    file_type = "apk"
    first_seen = "2026-12-26 02:55:29"
  condition:
    hash.sha256(0, filesize) == "e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c"
}
```

### Sample 58: `237786ae3efc1794`

| Field | Value |
|---|---|
| SHA-256 | `237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b` |
| Family label | `unknown` |
| File name | `237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b` |
| File type | `apk` |
| First seen | `2026-12-26 02:55:25` |
| Reporter | `chka` |
| Tags | `apk, archive, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce358f00f7ab273636ea387149407fbc` |
| SHA-1 | `4d9c8a92d7f9d4285bf9a652fe3f98a89b60608c` |
| SHA-256 | `237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b` |
| SHA3-384 | `b492c74270922f4e0d8d7e280018afdc2db9a37e703979d3444d64b1f134f47e91c09e42d480da02b0691d1ef31cb2e5` |
| TLSH | `T15083023789750B0FFDBEE23A383B418B2A3A5DC9915D2CE3854528F98C797E5A363101` |
| SSDEEP | `1536:w7w1E3gOuBAJC8SdGr1IpP5JJAvCs7IZi54vuzYVvuFLBTPEfyKh2/mQXjY/e:VOM8zrqpP5zaE/vuFLBTyyKxyjY/e` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_237786ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b"
    family = "unknown"
    file_name = "237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b"
    file_type = "apk"
    first_seen = "2026-12-26 02:55:25"
  condition:
    hash.sha256(0, filesize) == "237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b"
}
```

### Sample 59: `439bc34053203536`

| Field | Value |
|---|---|
| SHA-256 | `439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06` |
| Family label | `ConnectWise` |
| File name | `439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:54:19` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a445e7c5b414f09972fa96cc153181ca` |
| SHA-1 | `7b15b9ee9864340cd8e02fc9439a08dae29aa777` |
| SHA-256 | `439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06` |
| SHA3-384 | `0beb838093123288f4fce1232805d6f6e8a8d447547da11c416a320c726093f15d52890fb703285834b08c9eecff884c` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T139D61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| SSDEEP | `196608:8mfefPoMOo/K6Sdr3t8iCFKpj10LMOo/K6Sdr3t+MOo/K6Sdr3tTMOo/K6Sdr3tQ:/yK6cu1K70LyK6cUyK6cdyK6cu` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_059_439bc340
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06"
    family = "ConnectWise"
    file_name = "439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:54:19"
  condition:
    hash.sha256(0, filesize) == "439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06"
}
```

### Sample 60: `a3afa69bb4b887d6`

| Field | Value |
|---|---|
| SHA-256 | `a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a` |
| Family label | `Blackmoon` |
| File name | `a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:54:11` |
| Reporter | `Tuxxin` |
| Tags | `Blackmoon, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec8d1b9f6b90c24e8dd08ee1b2b8fcc1` |
| SHA-1 | `df10c589d01e6960ee48f5eebf3beb479a8afc71` |
| SHA-256 | `a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a` |
| SHA3-384 | `fc64c2e2845e9e9df26927a7961fbdb4e10459150b046d0f9cea5fd5612bb1970e92adb12fc2df8b2b2f2d5d1f7cfc21` |
| IMPHASH | `7bba94f76719412d1a3b9cecf60d58a5` |
| TLSH | `T12CB5B013F6C180B1D55A3570147B273AAD758F854E21CBC3A7A8FD792E322B2A73624D` |
| SSDEEP | `24576:Sn+cAQY3YXf027eawg3Srj9QH8VhLpHGuIA4ZfK+SbqLPHZKt71u3U6keRziBkUV:SFw0GQHQpHGyjTeR1jDeEFfN1kj` |
| ICON-DHASH | `d3c769258525555f` |

#### Technical Assessment

- The sample is tracked as `Blackmoon` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Blackmoon_060_a3afa69b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a"
    family = "Blackmoon"
    file_name = "a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:54:11"
  condition:
    hash.sha256(0, filesize) == "a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a"
}
```

### Sample 61: `d00b125dfdf652b3`

| Field | Value |
|---|---|
| SHA-256 | `d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958` |
| Family label | `unknown` |
| File name | `d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958.msi` |
| File type | `msi` |
| First seen | `2026-12-26 02:53:08` |
| Reporter | `Tuxxin` |
| Tags | `msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `939e2bc37d6f849e03bb223d9dd50cc4` |
| SHA-1 | `bca0e8ddc81a8c9c3ac48d7e946af054f0518de6` |
| SHA-256 | `d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958` |
| SHA3-384 | `bfda0c6cad35e04561cef18fee3f173ba34b26333e31b82b1aa27ccd5643ee8ecfa790ccbe700ae01b4ca25fe68d40dd` |
| TLSH | `T1CE22D5867A02C633D1406B354A974B5993762C04CF8B16073BBDB3985FBA1E039993F6` |
| SSDEEP | `192:xSAz4wvQCvL5HJKYc0gZ4DWvrNPZNSN30E8cA:xSAMQjPgZyUB/SNV8cA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_d00b125d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958"
    family = "unknown"
    file_name = "d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958.msi"
    file_type = "msi"
    first_seen = "2026-12-26 02:53:08"
  condition:
    hash.sha256(0, filesize) == "d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958"
}
```

### Sample 62: `42131c2962273a23`

| Field | Value |
|---|---|
| SHA-256 | `42131c2962273a23574c2577c3508f309de26756c335bbab913b51606bc4f144` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-26 02:50:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc51e22470d6b43e796a795403ca1daa` |
| SHA-1 | `a8f5def31fa4f18689cdc20b44422366201433c2` |
| SHA-256 | `42131c2962273a23574c2577c3508f309de26756c335bbab913b51606bc4f144` |
| SHA3-384 | `a30ca0dc64cbcdb8c0e28ec6795c01e163fa0cc213696a3f6c9773b195337a062f64cf6eb881bc2f01130b9ce9d08e20` |
| TLSH | `T147A35D05B70C0987E1675DF03E3F2BD2D3ED999021F4A649291EEB8A5272E3605C6ECD` |
| SSDEEP | `1536:W5a3L3aF0zy1P7b12AimlvwHrP8fAHAGTQ7Uz9+QsMpqpW4N4mDeXevBac+Vn:W5a7aFG+jUA3lW0ZMQOmf8mqIBann` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_42131c29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42131c2962273a23574c2577c3508f309de26756c335bbab913b51606bc4f144"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-26 02:50:04"
  condition:
    hash.sha256(0, filesize) == "42131c2962273a23574c2577c3508f309de26756c335bbab913b51606bc4f144"
}
```

### Sample 63: `8241b5b5ae4b45a9`

| Field | Value |
|---|---|
| SHA-256 | `8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38` |
| Family label | `ConnectWise` |
| File name | `8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38.msi` |
| File type | `msi` |
| First seen | `2026-12-26 02:48:18` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f588c0aba1f1797ab760d1dab7823fc3` |
| SHA-1 | `035f6cc0651b3c095168dc392cd0cf94eeb25829` |
| SHA-256 | `8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38` |
| SHA3-384 | `f150c3c155d5c97b08d9208e9e5f63c496032cec08073c32ad2eb309a29e1ecfb3f136477a6bccf4f7b32528ccb82f59` |
| TLSH | `T1EFD623116BF89678F0F26A35E876A0B1A5377C125E22D12E2324791E2C75EC0C9B3777` |
| SSDEEP | `196608:HHxcp9ym3nltDUJVMHxcp9ym3PHxcp9ym34Hxcp9ym3QHxcp9ym35Hxcp9ym3MHK:xGplprGpZGpGGp+GpLGpqGp1` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_063_8241b5b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38"
    family = "ConnectWise"
    file_name = "8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38.msi"
    file_type = "msi"
    first_seen = "2026-12-26 02:48:18"
  condition:
    hash.sha256(0, filesize) == "8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38"
}
```

### Sample 64: `1c8baeedaada3198`

| Field | Value |
|---|---|
| SHA-256 | `1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34` |
| Family label | `Snowlight` |
| File name | `1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34.elf` |
| File type | `elf` |
| First seen | `2026-12-26 02:48:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e64ea4293830e08a49d5a10321b0189` |
| SHA-1 | `0ed45491b935287f5c073f94ad93bcd90e0545e1` |
| SHA-256 | `1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34` |
| SHA3-384 | `42223804a1c319fd669fff5fbfb627207607604c54f53e5e90951a6fcbced6cd21e19d9c386aa1b781ff72e5779c378a` |
| TLSH | `T178E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3vJheuhiN5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbfJhArZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_064_1c8baeed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34"
    family = "Snowlight"
    file_name = "1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:48:08"
  condition:
    hash.sha256(0, filesize) == "1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34"
}
```

### Sample 65: `8786115dd46f18c4`

| Field | Value |
|---|---|
| SHA-256 | `8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b` |
| Family label | `njrat` |
| File name | `0BC2259737B6586B192D9048D0D8F37D.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:45:10` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0bc2259737b6586b192d9048d0d8f37d` |
| SHA-1 | `69fd37d61e38d15f41d633dbd13cd2f955591204` |
| SHA-256 | `8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b` |
| SHA3-384 | `e1d026ff50197765ad208910b6048944f438d1d675b2622f3b2577577177673c4f9b0f07dee5ae61d700b42b47dd964b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T113A2184E77658218C3ED1A7848B3632487B1F28BC951DF0B0CDA10DA2F236D16642BFE` |
| SSDEEP | `384:DW6K0USlMXMu7Oh8gjm6BKL46hQImHMaOWQ+dcs//34LAZSTHwG:i6K0UqMXr7w8gjm6mCbMWQuHqqG` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_065_8786115d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b"
    family = "njrat"
    file_name = "0BC2259737B6586B192D9048D0D8F37D.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:45:10"
  condition:
    hash.sha256(0, filesize) == "8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b"
}
```

### Sample 66: `dff100c4de10c315`

| Field | Value |
|---|---|
| SHA-256 | `dff100c4de10c31522ecbb8404ad25340bbcf8f2f692d95c5184604f67a8e82f` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-26 02:42:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `67f286996756151de0f20d21e8011587` |
| SHA-1 | `2d6a21d0dac8e4edafce7e15fe757d6faa97c3ff` |
| SHA-256 | `dff100c4de10c31522ecbb8404ad25340bbcf8f2f692d95c5184604f67a8e82f` |
| SHA3-384 | `5e50026a3f4e040353bb7c75c52949e4c3e3ed45a3494b42fc3125b9ed6c1118c7c5b644ed9f7edc0da523d89152eafd` |
| TLSH | `T182556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSZ:SDjxB4m5n8XlaPWi+d+a4TjxQP4H` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_066_dff100c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dff100c4de10c31522ecbb8404ad25340bbcf8f2f692d95c5184604f67a8e82f"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-26 02:42:03"
  condition:
    hash.sha256(0, filesize) == "dff100c4de10c31522ecbb8404ad25340bbcf8f2f692d95c5184604f67a8e82f"
}
```

### Sample 67: `18a8606c90149495`

| Field | Value |
|---|---|
| SHA-256 | `18a8606c90149495e1aa460fa5612d76fd1c074be598047f1889901bef41b237` |
| Family label | `SalatStealer` |
| File name | `0dff910b28a7728e1e347345d94d2e02da61431c_carved_embedded_pe_f23d7bfa27.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:41:43` |
| Reporter | `abuse_ch` |
| Tags | `exe, SalatStealer, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b420c0393b823b44bfbdcfe3d844afa9` |
| SHA-1 | `489aab25883e7dafc444a7d05f2ba0b923110c9d` |
| SHA-256 | `18a8606c90149495e1aa460fa5612d76fd1c074be598047f1889901bef41b237` |
| SHA3-384 | `551c834ba2eb8827d4df7c136c1c417bb173d9366c8290b07428ec4a3d648894dde067cf963bb4efdb328d187806d923` |
| IMPHASH | `929b4648e3739a83ea48fdec261ccbae` |
| TLSH | `T199667D03F69581E8C0AEC178835B9773EA72B88D0A34B6AF1BD44B112F66F506F5D718` |
| SSDEEP | `98304:Iem8gmMt2KlL42k3yvsOBnDVJ2AUN9RdTYQM3KsQ52r5fHFrCIljSXY9ROTzUWgw:8f/OTXWd3ATDpK1` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_067_18a8606c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18a8606c90149495e1aa460fa5612d76fd1c074be598047f1889901bef41b237"
    family = "SalatStealer"
    file_name = "0dff910b28a7728e1e347345d94d2e02da61431c_carved_embedded_pe_f23d7bfa27.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:41:43"
  condition:
    hash.sha256(0, filesize) == "18a8606c90149495e1aa460fa5612d76fd1c074be598047f1889901bef41b237"
}
```

### Sample 68: `fb2a602a2b657e63`

| Field | Value |
|---|---|
| SHA-256 | `fb2a602a2b657e639190f93c05e2b7224707a86910fa22bb379b43bd5a167142` |
| Family label | `SilentNet` |
| File name | `fb2a602a2b657e63.jar` |
| File type | `jar` |
| First seen | `2026-12-26 02:41:05` |
| Reporter | `ph4ntom_rev` |
| Tags | `jar, SilentNet, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c197a3d7c72c3fd0ae3b7d307e6729f9` |
| SHA-1 | `c4f164f246a842c95ff0f4d01337c2638fca4616` |
| SHA-256 | `fb2a602a2b657e639190f93c05e2b7224707a86910fa22bb379b43bd5a167142` |
| SHA3-384 | `919bc2267ea447505dbad876c8746b8d4dc60d07c6e59432263aae921e616f35503bc28b3e8c6088f4a7a0219582b55e` |
| TLSH | `T139E5331DD18B4EF4CC374B7942FB94529C090A60A6837F9B7C7959AE1C0A2CD0E63AF5` |
| SSDEEP | `49152:U2WQQ3p5I+wEFlHs66UbTSSZeSSMdIJD1+0pygq1oxnuLYANWL7O:U29U5INkls6Xb8SZdIJ5/DnxANWL7O` |

#### Technical Assessment

- The sample is tracked as `SilentNet` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SilentNet_068_fb2a602a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb2a602a2b657e639190f93c05e2b7224707a86910fa22bb379b43bd5a167142"
    family = "SilentNet"
    file_name = "fb2a602a2b657e63.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:41:05"
  condition:
    hash.sha256(0, filesize) == "fb2a602a2b657e639190f93c05e2b7224707a86910fa22bb379b43bd5a167142"
}
```

### Sample 69: `f8924d5ee0f2713a`

| Field | Value |
|---|---|
| SHA-256 | `f8924d5ee0f2713a1d4497a3f204c5c1cf28be270c2e6aaed1ed1f29643809a1` |
| Family label | `unknown` |
| File name | `f8924d5ee0f2713a.macho` |
| File type | `macho` |
| First seen | `2026-12-26 02:40:59` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, AtomicStealer, Mach-O, macho, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a8de2dbb64326d86900cb30bd5c9bd8` |
| SHA-1 | `e3fb152e472b5d5c135a52b138c3f2cd1dfc8d8d` |
| SHA-256 | `f8924d5ee0f2713a1d4497a3f204c5c1cf28be270c2e6aaed1ed1f29643809a1` |
| SHA3-384 | `5e3b2505c76cf9929c979ef4828b089e8110e0e55d5da9802d8248afb0d87a116b6846f0561ae86052668f2ce16d40ee` |
| TLSH | `T1E8161240CF6B5197ED9A4033ADCA4B154A743190CA88F8DA6351A247CE37393B7A74FE` |
| SSDEEP | `49152:66eprz82TCRVhKbuwRv5LQr61BClQE/6jpNerlZ5SZUzWOlihVZ4bKcBz53WBS1Z:4pK4pNerlZ5SZk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_f8924d5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8924d5ee0f2713a1d4497a3f204c5c1cf28be270c2e6aaed1ed1f29643809a1"
    family = "unknown"
    file_name = "f8924d5ee0f2713a.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:40:59"
  condition:
    hash.sha256(0, filesize) == "f8924d5ee0f2713a1d4497a3f204c5c1cf28be270c2e6aaed1ed1f29643809a1"
}
```

### Sample 70: `f57c39eb94e89437`

| Field | Value |
|---|---|
| SHA-256 | `f57c39eb94e894373f8a15715edcabb196e6d21a1c823f9e85775d7cf0944dd9` |
| Family label | `unknown` |
| File name | `f57c39eb94e89437.jar` |
| File type | `jar` |
| First seen | `2026-12-26 02:40:52` |
| Reporter | `ph4ntom_rev` |
| Tags | `DonkiLoader, jar, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `717a34b1369f395ab54e1dc41a921674` |
| SHA-1 | `840042b1aef83c7e568445934803342b56101c94` |
| SHA-256 | `f57c39eb94e894373f8a15715edcabb196e6d21a1c823f9e85775d7cf0944dd9` |
| SHA3-384 | `8796868b41763ec6fde233a622f97670b657f39f9b19c4debee0b795178b1982df0c60585a14a2d2f88bcd6c89bf564b` |
| TLSH | `T19FF3126A9D89D91CD2C71C3E654C643F79AD640EA4BD92DB3B3120FB1C11B831A0BBD6` |
| SSDEEP | `3072:ses40Sw5CwXMiIjvhoF7La9/Ma1S2N6wHq2jbCVsU29+H3sH7khJ4e:kp95h8iIjvhoFf811S2YKq2XosU24H3b` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_f57c39eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f57c39eb94e894373f8a15715edcabb196e6d21a1c823f9e85775d7cf0944dd9"
    family = "unknown"
    file_name = "f57c39eb94e89437.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:40:52"
  condition:
    hash.sha256(0, filesize) == "f57c39eb94e894373f8a15715edcabb196e6d21a1c823f9e85775d7cf0944dd9"
}
```

### Sample 71: `f2d1ad3aae9c0076`

| Field | Value |
|---|---|
| SHA-256 | `f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced` |
| Family label | `SalatStealer` |
| File name | `f2d1ad3aae9c0076.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:40:47` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, SalatStealer, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f26ff988cea5e9e226a0bbaa4e02c9d` |
| SHA-1 | `8d0b7c2ab89d576342a1c98a2ccd16219dd06a91` |
| SHA-256 | `f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced` |
| SHA3-384 | `1fa15e353d41398850160197968cacef4276accd73dc41d7076adee9b5d1bab7e32658406c7ea94bd412a11c50ed360a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10E3733F07BC65CC9C6CA437CC8A18D52515B74B94138A58C7BA12B0B9CAF9D8FDB0663` |
| SSDEEP | `393216:5b6QNifRrXW8nyTNhEpik+PvrDiog0zkEvyg4oU2Oz69fr+hdpnZv5ZEjZiaTHr3:56Q8f5XW8nypepikYv690wEKg4/2OzuK` |
| ICON-DHASH | `f0ccf0b2b2b2f0f0` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_071_f2d1ad3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced"
    family = "SalatStealer"
    file_name = "f2d1ad3aae9c0076.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:40:47"
  condition:
    hash.sha256(0, filesize) == "f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced"
}
```

### Sample 72: `f23d7bfa275108fc`

| Field | Value |
|---|---|
| SHA-256 | `f23d7bfa275108fc4bcd705b80faea780cf2e6d01dccd416c32213c122ffff89` |
| Family label | `RustyStealer` |
| File name | `0dff910b28a7728e1e347345d94d2e02da61431c_carved_embedded_pe_f23d7bfa27.exe` |
| File type | `exe` |
| First seen | `2026-12-26 02:40:24` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, RustyStealer, SalatStealer, stealer, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1c044c20c005017466fecf7f33698701` |
| SHA-1 | `e9526b184fd819ed80116fb70bcd9261478f04ee` |
| SHA-256 | `f23d7bfa275108fc4bcd705b80faea780cf2e6d01dccd416c32213c122ffff89` |
| SHA3-384 | `93bef0b6e70130db9f9346fd56a7f61773e6c8f3ce5da04333ffbf84b1f60b9653c850b02a3e9be09886266bf4be2d61` |
| IMPHASH | `b6c0c50925190faee8aea563b239030b` |
| TLSH | `T1E7B5337CB33139B3C56370B17A2EA2768A7C4489D7DC8495D8AE944CE924F7920E09DF` |
| SSDEEP | `49152:YTfFkxvbp+1v/YnMXads3MC7hmgNcIwAtgyn1mry1dXcCPkHEmSZ6gh:cFkxbpoIMYs3MC7hNNfNgyn1NXRkHEm+` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_072_f23d7bfa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f23d7bfa275108fc4bcd705b80faea780cf2e6d01dccd416c32213c122ffff89"
    family = "RustyStealer"
    file_name = "0dff910b28a7728e1e347345d94d2e02da61431c_carved_embedded_pe_f23d7bfa27.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:40:24"
  condition:
    hash.sha256(0, filesize) == "f23d7bfa275108fc4bcd705b80faea780cf2e6d01dccd416c32213c122ffff89"
}
```

### Sample 73: `f1dad76b0f3eabb9`

| Field | Value |
|---|---|
| SHA-256 | `f1dad76b0f3eabb9fb015603164833e9845cbc79585fd52668ec308334bc060a` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-26 02:40:18` |
| Reporter | `ph4ntom_rev` |
| Tags | `ARM, elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `29d89502b7963d658e747ff32545bbe9` |
| SHA-1 | `5ba702cea7bbae0c0cc6cd4f8509f5fdece964e2` |
| SHA-256 | `f1dad76b0f3eabb9fb015603164833e9845cbc79585fd52668ec308334bc060a` |
| SHA3-384 | `07ac51f19dc65e29b8976af9502e0dcfed768dfa69261cb4a505fd692fb3c048943b260a4e1ed7035d72e6571dfb504f` |
| TLSH | `T1FCA34A54FC529A02CAD526B7FB1E428D372B17F8D2EA72039D256F21238B85B0F7B541` |
| TELFHASH | `t1e121ed60cf9419ec27f8505d82cee0656ba471a77e273c23a1296d4789c33c1b43944a` |
| SSDEEP | `1536:xCtaPqKTsK/jRPvtgN/N6tSwEOjZ55WkPZ1Wm2ijpuA1mBgIZwB6WX/rkA:xC50sKVXegtSw9Z/WaZYapug2gaSrkA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_f1dad76b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1dad76b0f3eabb9fb015603164833e9845cbc79585fd52668ec308334bc060a"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-26 02:40:18"
  condition:
    hash.sha256(0, filesize) == "f1dad76b0f3eabb9fb015603164833e9845cbc79585fd52668ec308334bc060a"
}
```

### Sample 74: `efc4126c4708cae7`

| Field | Value |
|---|---|
| SHA-256 | `efc4126c4708cae78a903cb22ec00235eecf875b5baff9e472f4110117bb81a7` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-26 02:40:13` |
| Reporter | `ph4ntom_rev` |
| Tags | `ARM, elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0cc91045d062b048633ea4ae16f692d1` |
| SHA-1 | `f1dc3ca6a28e964b78757d4a7608e7fa1c4b195b` |
| SHA-256 | `efc4126c4708cae78a903cb22ec00235eecf875b5baff9e472f4110117bb81a7` |
| SHA3-384 | `53494470a07abb753a84dd3ab75c262c028519732e2f2304f7057e57751fde64f837d27345b7fefc5383690d03934e52` |
| TLSH | `T1D4245B41B9408D21CEE7EA75B54D41AD33175BB8CBFB7121FE681F50178A6870E3AE09` |
| TELFHASH | `t16bc08c3083188afc8be86021c258233bb2b07605120211c462c8be4baf21f47ea37803` |
| SSDEEP | `3072:GUQTUqeItXJitspXnWP8YockuyxqajnC1DtdYr+YYkrpj7AFUXokytven3GFsGN/:GUR6WvockuyxTn0ZdYr+YhrpXGM2/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_efc4126c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efc4126c4708cae78a903cb22ec00235eecf875b5baff9e472f4110117bb81a7"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-26 02:40:13"
  condition:
    hash.sha256(0, filesize) == "efc4126c4708cae78a903cb22ec00235eecf875b5baff9e472f4110117bb81a7"
}
```

### Sample 75: `edd25b57727d7230`

| Field | Value |
|---|---|
| SHA-256 | `edd25b57727d7230d41568615e5be94961e69b301e72c5251a88244c697ddafb` |
| Family label | `unknown` |
| File name | `edd25b57727d7230.macho` |
| File type | `macho` |
| First seen | `2026-12-26 02:40:07` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, AtomicStealer, Mach-O, macho, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0016614bf74eee851614990de217c277` |
| SHA-1 | `37684f1f918c15c3fe32cc696bf25d2a9850b973` |
| SHA-256 | `edd25b57727d7230d41568615e5be94961e69b301e72c5251a88244c697ddafb` |
| SHA3-384 | `cf7d09f16bb46edf6cbc50bc281b07b5cfbce4ed93f887a00ddb35d917150fd52c64112be2acef9c19e7c8c683234f76` |
| TLSH | `T1B51612308B5B60A7E8420033ACDA4B458A7416B0DD4DEDE61745E26ADF3B7D3B3914BB` |
| SSDEEP | `49152:8H/Wy9Ce/K/A2asqzFtjIJ4VUFKEOpkh/c9sy9yuRs5MsMA+zhlnItODm1Yd:WvIc9T` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_edd25b57
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "edd25b57727d7230d41568615e5be94961e69b301e72c5251a88244c697ddafb"
    family = "unknown"
    file_name = "edd25b57727d7230.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:40:07"
  condition:
    hash.sha256(0, filesize) == "edd25b57727d7230d41568615e5be94961e69b301e72c5251a88244c697ddafb"
}
```

### Sample 76: `eb66ff2dda534f44`

| Field | Value |
|---|---|
| SHA-256 | `eb66ff2dda534f44c104ee5e0feef9de205a537440eefbbb364ef182e125d654` |
| Family label | `Mirai` |
| File name | `bot` |
| File type | `elf` |
| First seen | `2026-12-26 02:39:59` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai, Tsunami` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5553e63c7fd94e7ad8c89ff2968614d` |
| SHA-1 | `6e93b4f2b71115f2eefc7247e241bf6173915455` |
| SHA-256 | `eb66ff2dda534f44c104ee5e0feef9de205a537440eefbbb364ef182e125d654` |
| SHA3-384 | `0698ab997a3c1cd01eaa8d650e86d387aff6c6b25ef6953e2543cb7713639894f0d071b3edc437ca1309709846b91025` |
| TLSH | `T16A05D545FE4E0B5EC93487324AFB153A3675A0CE0710D31B29ACA6397853760EF1ABD5` |
| TELFHASH | `t1aaf0ab46adbe4a3c58e75674dc4c03aad203651324279730afa8c7d0803f41ac63cb0f` |
| SSDEEP | `12288:VfOHzzX1A5AEyh1AEA1AEzox6rQxiZSuRhQOnwUoHcYkY:VmHvX1A2ViBiHx6rQM4uRhOUoHcYkY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_eb66ff2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb66ff2dda534f44c104ee5e0feef9de205a537440eefbbb364ef182e125d654"
    family = "Mirai"
    file_name = "bot"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:59"
  condition:
    hash.sha256(0, filesize) == "eb66ff2dda534f44c104ee5e0feef9de205a537440eefbbb364ef182e125d654"
}
```

### Sample 77: `eab38384b1d75dff`

| Field | Value |
|---|---|
| SHA-256 | `eab38384b1d75dff9a7108706ba06b2eef6c38cb5a6f78b8c74a7012a9873330` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-12-26 02:39:54` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai, MPSL` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1c0023fc89459e3b13e1a9361399f06c` |
| SHA-1 | `2960a9726be54d80e34b0fc6cb64873e5adc847c` |
| SHA-256 | `eab38384b1d75dff9a7108706ba06b2eef6c38cb5a6f78b8c74a7012a9873330` |
| SHA3-384 | `de32acb256e09838ac8a8364dc457c785a731d46189eb75feacd3e304bdd1335f0631102bc3c9cbc593582b8b0951e90` |
| TLSH | `T1F834E507AF710FF7F45BEC3B05E50A19419C6C9A1ABB3B76B970D908BA4638B49C3560` |
| SSDEEP | `3072:fuHYn0R1TMg89HYmWUQh7gmZiPUdLnY8pXzdlNEgiuhr8OUjWRNcISxufI4qZGlS:fuHTR1NmWUYgmfkSfjYSck9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_eab38384
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eab38384b1d75dff9a7108706ba06b2eef6c38cb5a6f78b8c74a7012a9873330"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:54"
  condition:
    hash.sha256(0, filesize) == "eab38384b1d75dff9a7108706ba06b2eef6c38cb5a6f78b8c74a7012a9873330"
}
```

### Sample 78: `e8abd84681ce12f6`

| Field | Value |
|---|---|
| SHA-256 | `e8abd84681ce12f65dcdc71e54865d4d612833214915f292a1dcb741fc407d6f` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-26 02:39:49` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, MIPS, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `824a807a3b55e023891728c3b8436f48` |
| SHA-1 | `3de2ccbe85f8935e26dd36ef771207517ba6e393` |
| SHA-256 | `e8abd84681ce12f65dcdc71e54865d4d612833214915f292a1dcb741fc407d6f` |
| SHA3-384 | `e0e625045b0884372ecb7c6bb4af3e73abfbac99f7dba7841fceecff169731e2252882696f486fcce6b4333dff778090` |
| TLSH | `T1EF24D70FEE119FBDF359877587B74E20476826922BE2D2B6E16CE6401E3028D580FF95` |
| TELFHASH | `t14a11bf9c497026e497365cc92a5debb7d1a030df1b226d378e21b8ed7bbd8828d00c0c` |
| SSDEEP | `3072:aUqMP7+WnCXEMDtXuDqoGY3WFUXo+ytve/yOf:aIaVc2WYSaOf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_e8abd846
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8abd84681ce12f65dcdc71e54865d4d612833214915f292a1dcb741fc407d6f"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:49"
  condition:
    hash.sha256(0, filesize) == "e8abd84681ce12f65dcdc71e54865d4d612833214915f292a1dcb741fc407d6f"
}
```

### Sample 79: `e8a15df594ff3036`

| Field | Value |
|---|---|
| SHA-256 | `e8a15df594ff303680a05e3409a253a77b828436b0349388be613a619c854c37` |
| Family label | `unknown` |
| File name | `e8a15df594ff3036.apk` |
| File type | `apk` |
| First seen | `2026-12-26 02:39:43` |
| Reporter | `ph4ntom_rev` |
| Tags | `apk, BadPack, Banker, Dropper, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3863ff4dfef50976f94a0a21878adb0d` |
| SHA-1 | `e1b715fb523bc6afa30154ea26991e64f6109070` |
| SHA-256 | `e8a15df594ff303680a05e3409a253a77b828436b0349388be613a619c854c37` |
| SHA3-384 | `0a75d6241babbb2dc603e94ca007469c2890f23bb95d0d16d5b7585afbd5aecab7067588db279b53e138e190c18afcf6` |
| TLSH | `T160D61242FF49483AD8B62475671E133076266C988B9193C7A644B72C79F3AD88F7DBC0` |
| SSDEEP | `393216:fDa3igdUoQMuEZj6p37io+0mYf2kF8GL4w9uYyQ+vB5:JgdUo+EZjm+o+lWGe99uYyQ+p5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_e8a15df5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8a15df594ff303680a05e3409a253a77b828436b0349388be613a619c854c37"
    family = "unknown"
    file_name = "e8a15df594ff3036.apk"
    file_type = "apk"
    first_seen = "2026-12-26 02:39:43"
  condition:
    hash.sha256(0, filesize) == "e8a15df594ff303680a05e3409a253a77b828436b0349388be613a619c854c37"
}
```

### Sample 80: `e856a66f553090e6`

| Field | Value |
|---|---|
| SHA-256 | `e856a66f553090e600679f5a74187a9af4da1b80e5465c6794c95f39fe0ebee6` |
| Family label | `Mirai` |
| File name | `aarch64` |
| File type | `elf` |
| First seen | `2026-12-26 02:39:34` |
| Reporter | `ph4ntom_rev` |
| Tags | `AArch64, elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `69304e2ee9e02e3330ae53b03495f434` |
| SHA-1 | `c61f69098122f7daab185e535c3faec803ff49c5` |
| SHA-256 | `e856a66f553090e600679f5a74187a9af4da1b80e5465c6794c95f39fe0ebee6` |
| SHA3-384 | `98bc7dc5a3db10cf26a0233f2cc7389e1781560e529edb15abf29f3309ae45abbf025c489d347bfd9e6c08eaca37517c` |
| TLSH | `T189056C59FE4E3C52E3DBE37CDF4983A1622B75E1E32351633A81020CD5C6AE9CBA1915` |
| SSDEEP | `12288:TVLJRCHRTjkcDHdo6aFsboI1j9k46W11+hs2d+HQs5CL08Fw2E:TRvKHDZsM511+Bd+H+b` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_080_e856a66f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e856a66f553090e600679f5a74187a9af4da1b80e5465c6794c95f39fe0ebee6"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:34"
  condition:
    hash.sha256(0, filesize) == "e856a66f553090e600679f5a74187a9af4da1b80e5465c6794c95f39fe0ebee6"
}
```

### Sample 81: `e7bea68d7ee0b08f`

| Field | Value |
|---|---|
| SHA-256 | `e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377` |
| Family label | `GodPotato` |
| File name | `e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9.dll` |
| File type | `dll` |
| First seen | `2026-12-26 02:39:27` |
| Reporter | `ph4ntom_rev` |
| Tags | `dll, DotNet, GodPotato, loader, RunPE` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `591c6e01f62d523feaec752b933d8315` |
| SHA-1 | `b0b8ab6f405c25943ae3208b1ffbd7c71b8997d4` |
| SHA-256 | `e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377` |
| SHA3-384 | `e4e87aabb4bf900a350bb0a8d141d583f8943136ea0e39cc3409f69d4522a835c0d82a59a08b5371233f9d8b99289a23` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T19E347C113BFC0621E2FF9B79E4F1010146B6F85EA936CB9E0D89919D1B63700DA53BA7` |
| SSDEEP | `3072:vtj2bwqyRAKaPD1IRLKq1G/Gm+xO/MIWpO70mn1TjsPDTJEldLoqrK9EqIPbJZx2:5xaPhI/EMudWpO70mnhwB2iabJZrVK` |

#### Technical Assessment

- The sample is tracked as `GodPotato` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_GodPotato_081_e7bea68d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377"
    family = "GodPotato"
    file_name = "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9.dll"
    file_type = "dll"
    first_seen = "2026-12-26 02:39:27"
  condition:
    hash.sha256(0, filesize) == "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377"
}
```

### Sample 82: `dd72fbdb327f046f`

| Field | Value |
|---|---|
| SHA-256 | `dd72fbdb327f046f33f18b85845c6e9a63f3ff0e571ffc101909f96a99eea837` |
| Family label | `SilentNet` |
| File name | `dd72fbdb327f046f.jar` |
| File type | `jar` |
| First seen | `2026-12-26 02:39:21` |
| Reporter | `ph4ntom_rev` |
| Tags | `jar, SilentNet, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1fcde0fe1ba1ff65f6e8889e801a48e3` |
| SHA-1 | `55dab9e9db4844f2331bd8562841eb266455776a` |
| SHA-256 | `dd72fbdb327f046f33f18b85845c6e9a63f3ff0e571ffc101909f96a99eea837` |
| SHA3-384 | `3de08407e79eb4c2bcd84374402d0d473e7ab0d97d1e8dd6f55c3526eb4011d26b9de3cd233f0c9fcfd6636b6b3324ab` |
| TLSH | `T1C51633393D2CD619C5432BB78C400EE1653DD0462875EFAECB2C49C8FA9AE844B159FE` |
| SSDEEP | `98304:vkRr/VazxCPCcsRHdBuXk75YnIn4It+QQqvk0WWfDUC5Qfkq75DxO:cpd0+W9cc5AIn4U+QQd0WYDUeQ8cdxO` |

#### Technical Assessment

- The sample is tracked as `SilentNet` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SilentNet_082_dd72fbdb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd72fbdb327f046f33f18b85845c6e9a63f3ff0e571ffc101909f96a99eea837"
    family = "SilentNet"
    file_name = "dd72fbdb327f046f.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:39:21"
  condition:
    hash.sha256(0, filesize) == "dd72fbdb327f046f33f18b85845c6e9a63f3ff0e571ffc101909f96a99eea837"
}
```

### Sample 83: `dc00d099541619de`

| Field | Value |
|---|---|
| SHA-256 | `dc00d099541619de9a82367e573062f23eac8a4f0cb5603a0fe42257233e3a02` |
| Family label | `unknown` |
| File name | `dc00d099541619de.macho` |
| File type | `macho` |
| First seen | `2026-12-26 02:39:15` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, AtomicStealer, Mach-O, macho, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d5658a46fc4e3262c91f4b6ab8520ca3` |
| SHA-1 | `61979f5af986ee9f7c2a1d56fcc09c03bbf869fd` |
| SHA-256 | `dc00d099541619de9a82367e573062f23eac8a4f0cb5603a0fe42257233e3a02` |
| SHA3-384 | `ea2e408d80c5e407d3279cabcdf7c0e9feec1dd564ca976a04ce2735d9cb2388486a46478dc4b87197d11fe1af07efe6` |
| TLSH | `T12F161260CF5BA0A7E9460033EDDA4F054A3021A0CE49DDE51355F259EE337E3B6A687B` |
| SSDEEP | `49152:y+mamoR3GN3i8mRdfCLswRl2zkOYXxgdQl1ZKkTrG3TUe89fVIdYd:y+mxRozkO06Ql1Zv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_dc00d099
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc00d099541619de9a82367e573062f23eac8a4f0cb5603a0fe42257233e3a02"
    family = "unknown"
    file_name = "dc00d099541619de.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:39:15"
  condition:
    hash.sha256(0, filesize) == "dc00d099541619de9a82367e573062f23eac8a4f0cb5603a0fe42257233e3a02"
}
```

### Sample 84: `db4f2205ac993c48`

| Field | Value |
|---|---|
| SHA-256 | `db4f2205ac993c4860a38f26f8256f55686ba360bf048624a943524ff9a961b4` |
| Family label | `unknown` |
| File name | `db4f2205ac993c48.apk` |
| File type | `apk` |
| First seen | `2026-12-26 02:39:08` |
| Reporter | `ph4ntom_rev` |
| Tags | `apk, BadPack, Banker, Dropper, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2269ce940eeb12ee84f967fcec83c7e9` |
| SHA-1 | `3c56f2e3a466239df4deb57b899ec7d75cb27fe0` |
| SHA-256 | `db4f2205ac993c4860a38f26f8256f55686ba360bf048624a943524ff9a961b4` |
| SHA3-384 | `8b25e6e5ea41861c04cc5d70d22a4eb7fbfd80b98c804430a1df25af66818c0a9939344b4488cba7d095240ed5902bb3` |
| TLSH | `T101D61252FF49883AD8B36474571A123076166DA88BE193C76608B71C78F7AD88F3DBD0` |
| SSDEEP | `196608:cDTK62WGb3/zQ9X0gJAwQjBT8Cjfo39Vt5YNy20O25PJgKJp7YHHLyQSdiHLHf:cDm5b3/za0wAHf0x56Luh4HryQjzf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_db4f2205
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db4f2205ac993c4860a38f26f8256f55686ba360bf048624a943524ff9a961b4"
    family = "unknown"
    file_name = "db4f2205ac993c48.apk"
    file_type = "apk"
    first_seen = "2026-12-26 02:39:08"
  condition:
    hash.sha256(0, filesize) == "db4f2205ac993c4860a38f26f8256f55686ba360bf048624a943524ff9a961b4"
}
```

### Sample 85: `e126d554b606b95d`

| Field | Value |
|---|---|
| SHA-256 | `e126d554b606b95de8e4efbded52d8d511b756c6a2cb1737633e5ef3d4b1bf1c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-26 02:39:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a6e099c7f5bfc4124debf7a1234b3a7` |
| SHA-1 | `17b475de9e27837e8cb04d06d3d49b0c2a890af5` |
| SHA-256 | `e126d554b606b95de8e4efbded52d8d511b756c6a2cb1737633e5ef3d4b1bf1c` |
| SHA3-384 | `9bc921bf870696f6f2abda1edcd2b5ccb52e3fbb484035e41fae8af96191aebc443c18d81bdd0a76955fb3744c33165b` |
| TLSH | `T15A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSR:SDjxB4m5n8XlaPWi+d+a4TjxQP4X` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_085_e126d554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e126d554b606b95de8e4efbded52d8d511b756c6a2cb1737633e5ef3d4b1bf1c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:06"
  condition:
    hash.sha256(0, filesize) == "e126d554b606b95de8e4efbded52d8d511b756c6a2cb1737633e5ef3d4b1bf1c"
}
```

### Sample 86: `db4be0a00e6aebb9`

| Field | Value |
|---|---|
| SHA-256 | `db4be0a00e6aebb966322ca21357c44a6d5bb7cae1514e70e83db4046ef811fd` |
| Family label | `unknown` |
| File name | `db4be0a00e6aebb9.macho` |
| File type | `macho` |
| First seen | `2026-12-26 02:38:58` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, AtomicStealer, Mach-O, macho, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8cd947fc2613b88cd42d3c8e4dc6f12c` |
| SHA-1 | `6d1a8061dc0bdd5d8167694b3c56c4384016d416` |
| SHA-256 | `db4be0a00e6aebb966322ca21357c44a6d5bb7cae1514e70e83db4046ef811fd` |
| SHA3-384 | `23ddb8eb7cc9b1487dbaaaa26d1526ceab5fbee5e36e3937ad97ab1205331373401f634128b7200afe6273f58cdf0870` |
| TLSH | `T19D061210972E20B5D5442973AC061FA994F41FD4043CEEF85BB5AFB1BE33B22A6B3654` |
| SSDEEP | `49152:QHSgs2VWndZr9dSAxWZyaK6C8seC1SgMGzCzFZpddCeJc76Eq2:+j8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_db4be0a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db4be0a00e6aebb966322ca21357c44a6d5bb7cae1514e70e83db4046ef811fd"
    family = "unknown"
    file_name = "db4be0a00e6aebb9.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:38:58"
  condition:
    hash.sha256(0, filesize) == "db4be0a00e6aebb966322ca21357c44a6d5bb7cae1514e70e83db4046ef811fd"
}
```

### Sample 87: `d6f46730bfe8960a`

| Field | Value |
|---|---|
| SHA-256 | `d6f46730bfe8960a777e2f755e211ed93afd3761db93e112dbb857350ea91e41` |
| Family label | `Mirai` |
| File name | `gay.arm7` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:51` |
| Reporter | `ph4ntom_rev` |
| Tags | `ARM, DoH, elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `98362aaa1d311c818894b6002a8093b7` |
| SHA-1 | `756b9c233cc4f88db0977bafbc3c28d590c4e5e0` |
| SHA-256 | `d6f46730bfe8960a777e2f755e211ed93afd3761db93e112dbb857350ea91e41` |
| SHA3-384 | `cc97e98471afd569562dccc7835e8104db65f1cab932eb0e8c98fb4925120c984dab14b4f3ac8c4b96877f3bf0c3270c` |
| TLSH | `T1E6742A29FD819B91D1C526BFFF5E824933136BBCE2ED7102ED146F6537CA84A0E6A101` |
| SSDEEP | `6144:zYSl4u5LUHQo2FByWfYxUU7dtrR+FAeuC5/HJRaC62pkqq5ZAEFFlqqD21r:zYSlnrFByWgxb7dK3L/HJRaj2pkqqfzK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_d6f46730
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6f46730bfe8960a777e2f755e211ed93afd3761db93e112dbb857350ea91e41"
    family = "Mirai"
    file_name = "gay.arm7"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:51"
  condition:
    hash.sha256(0, filesize) == "d6f46730bfe8960a777e2f755e211ed93afd3761db93e112dbb857350ea91e41"
}
```

### Sample 88: `d5cbd334cbc54c5e`

| Field | Value |
|---|---|
| SHA-256 | `d5cbd334cbc54c5e8887c10258c71b5296869f2353c37c5564f3ffc763bb8262` |
| Family label | `unknown` |
| File name | `d5cbd334cbc54c5e.apk` |
| File type | `apk` |
| First seen | `2026-12-26 02:38:45` |
| Reporter | `ph4ntom_rev` |
| Tags | `apk, BadPack, Banker, Dropper` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43fbeafa60be09b71a9ff63b2fbcaae8` |
| SHA-1 | `9dc27bb770b13e92dde7231db156a9f3ff90eae3` |
| SHA-256 | `d5cbd334cbc54c5e8887c10258c71b5296869f2353c37c5564f3ffc763bb8262` |
| SHA3-384 | `67bd955b3bdc92c6934586b3b841f34c692def1909260ebc0286ad9c9b53297af7eeaa1994958816ff18971f7f184850` |
| TLSH | `T1EF4733CBB416BD7BC87749FC187B2716563DCA4543E4824F8499AB1C286B1D0A33D8EB` |
| SSDEEP | `786432:lEeJP1NYCQ6F1jgtUq4he3/Ce71Bw4f22:lv91NYCQKdgtUq4AaeRBFf22` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_d5cbd334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5cbd334cbc54c5e8887c10258c71b5296869f2353c37c5564f3ffc763bb8262"
    family = "unknown"
    file_name = "d5cbd334cbc54c5e.apk"
    file_type = "apk"
    first_seen = "2026-12-26 02:38:45"
  condition:
    hash.sha256(0, filesize) == "d5cbd334cbc54c5e8887c10258c71b5296869f2353c37c5564f3ffc763bb8262"
}
```

### Sample 89: `d59264c0e6df968e`

| Field | Value |
|---|---|
| SHA-256 | `d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f12d1e30aaf95b5b29` |
| Family label | `Mirai` |
| File name | `d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f1` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:33` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `271b0eb4616ec4398be085e075a8aafa` |
| SHA-1 | `1991a373c5e3a3afafbd2e7b2492d594abad3b8e` |
| SHA-256 | `d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f12d1e30aaf95b5b29` |
| SHA3-384 | `d496d85fb0a1ba91fe99aec44e63823eb99acb3c5bd3001e2b3b6366d0f71a56561be98fb91101458bcfdc11fc2c80b8` |
| TLSH | `T18F318B9797D37D2BCC940273DCAF5710E362AE54C69EF403E72212190C2E71A1F2218A` |
| TELFHASH | `t19f900224424f44549a804241e0dd66018ed0e3131125289007d0444014033206005141` |
| SSDEEP | `48:JYolMOFqDPtRrkFSy4WzLmGIfNy3hFqDPtRrH:JYolMOFwrkFMWzSK3hFwrH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_d59264c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f12d1e30aaf95b5b29"
    family = "Mirai"
    file_name = "d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f1"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:33"
  condition:
    hash.sha256(0, filesize) == "d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f12d1e30aaf95b5b29"
}
```

### Sample 90: `d4316860c54bc266`

| Field | Value |
|---|---|
| SHA-256 | `d4316860c54bc2660be43d3127c4f4a6ac8ded6f22d5ffa3f9a018dd0c55bb47` |
| Family label | `unknown` |
| File name | `d4316860c54bc266.macho` |
| File type | `macho` |
| First seen | `2026-12-26 02:38:30` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, AtomicStealer, Mach-O, macho, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6789baa910056b6deb9281076006c8e` |
| SHA-1 | `8579bb4792b2941fcf49e3555c2ea4de32c7c87b` |
| SHA-256 | `d4316860c54bc2660be43d3127c4f4a6ac8ded6f22d5ffa3f9a018dd0c55bb47` |
| SHA3-384 | `288fbc213adfdf6e6d1ab899dd64a56a3df8b7df40f91c16459fee7d6abbd391cdd5d76dc5e739f615985a9029a6bde4` |
| TLSH | `T1441623286EF1D277EC8965739C5E1F2245215AE00E04B7FE227B87976D36E23B297031` |
| SSDEEP | `49152:P1WMtOF1SG78+oV1Gkk9iZU+VdLfi5Y5Gu/bL/Lkt1S2LOa0V1Y4q3MrmD:PAQa5Y5GKO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_d4316860
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4316860c54bc2660be43d3127c4f4a6ac8ded6f22d5ffa3f9a018dd0c55bb47"
    family = "unknown"
    file_name = "d4316860c54bc266.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:38:30"
  condition:
    hash.sha256(0, filesize) == "d4316860c54bc2660be43d3127c4f4a6ac8ded6f22d5ffa3f9a018dd0c55bb47"
}
```

### Sample 91: `d0f39d5206a1cf19`

| Field | Value |
|---|---|
| SHA-256 | `d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6` |
| Family label | `Mirai` |
| File name | `d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf514383` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:22` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89a0eb169d0b53dac4be0a963daa7982` |
| SHA-1 | `083f71ab81deed7348a292e2ba848d9d6837ef16` |
| SHA-256 | `d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6` |
| SHA3-384 | `a04996731187826686b6914fd6396c6a1b5474fe9d87b0c895a242177df28ee1929b1833b7caea8c6c07dc5f38d5cd3f` |
| TLSH | `T1814123976FC23F2BCCA58D328C9F270173E59865D25EB252D3216A147C3E7156BA2098` |
| SSDEEP | `48:kff2MpnuDWlFqDPtRrkFSy4WzLmGIfNy3z:kffHpnuqlFwrkFMWzSK3z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_d0f39d52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6"
    family = "Mirai"
    file_name = "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf514383"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:22"
  condition:
    hash.sha256(0, filesize) == "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6"
}
```

### Sample 92: `c1aef4f0c9331e3e`

| Field | Value |
|---|---|
| SHA-256 | `c1aef4f0c9331e3edc4a47dcde5056bb6bfe5192c82917bf7c65e62d71b0b7ad` |
| Family label | `unknown` |
| File name | `c1aef4f0c9331e3e.jar` |
| File type | `jar` |
| First seen | `2026-12-26 02:38:19` |
| Reporter | `ph4ntom_rev` |
| Tags | `DonkiLoader, jar, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `55e60e40469e5debe8b0a4ee013358ad` |
| SHA-1 | `b5c382c013cba9a9ee7be9028564890637c7ec05` |
| SHA-256 | `c1aef4f0c9331e3edc4a47dcde5056bb6bfe5192c82917bf7c65e62d71b0b7ad` |
| SHA3-384 | `85d5d06827fa318b69e61f75fb1f030d416fe5974e27a542611dfc4b43fc5fed4a855f8046635010210b0ad09fb3e55e` |
| TLSH | `T1620402FE7FC8C530DE56953CA27ABFFBE9E518D87186652302E4348548B2D0837169CA` |
| SSDEEP | `3072:/yORTk23XRpm95hIjwWklWpseTPB4HOgHj6szlqypvLGzNE0S4T7VOVHWJ6Cr:FNk23XYkwWcWp3Tp4DpzvLkE0dT6HWh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_c1aef4f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1aef4f0c9331e3edc4a47dcde5056bb6bfe5192c82917bf7c65e62d71b0b7ad"
    family = "unknown"
    file_name = "c1aef4f0c9331e3e.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:38:19"
  condition:
    hash.sha256(0, filesize) == "c1aef4f0c9331e3edc4a47dcde5056bb6bfe5192c82917bf7c65e62d71b0b7ad"
}
```

### Sample 93: `c0e061b9767913eb`

| Field | Value |
|---|---|
| SHA-256 | `c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e9152308ed5edad3e14316` |
| Family label | `Mirai` |
| File name | `c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e91523` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:14` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `032dc2f2cfea230976241fba28b69b01` |
| SHA-1 | `1670edde6ef2570db25e1efede107cdf75a00741` |
| SHA-256 | `c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e9152308ed5edad3e14316` |
| SHA3-384 | `e03f0f339dd1cdf17806ea16fc1abce5625b6f989e809ba5f80cef76f7f78d8590dcdb1f153b27da2600e22ee6f11590` |
| TLSH | `T11941241A5FC01F36CD61CC33595F271136CD942BA16E6352A330E520BD3FA06A7E3468` |
| SSDEEP | `48:kff2MpnuDW3l6df9HOScTLmPkOTlFSXZ/tRrkFSy4WzLG:kffHpnuq8f9uS4LmrTGJ/rkFMWz6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_c0e061b9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e9152308ed5edad3e14316"
    family = "Mirai"
    file_name = "c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e91523"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:14"
  condition:
    hash.sha256(0, filesize) == "c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e9152308ed5edad3e14316"
}
```

### Sample 94: `bce491c320d23075`

| Field | Value |
|---|---|
| SHA-256 | `bce491c320d230753878ad66381a4c4dd7490430defae8a0f8f8745b945be131` |
| Family label | `Mirai` |
| File name | `jklmpsl` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:10` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai, MPSL, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e288f91dcf66209198d33829ff43599` |
| SHA-1 | `86dc47043a2ea42d276cd8cbf9ca73bf21827136` |
| SHA-256 | `bce491c320d230753878ad66381a4c4dd7490430defae8a0f8f8745b945be131` |
| SHA3-384 | `cc97491b6bca0ee981af5f9d407f93119c149c03ba49968772ba65a44adf74e0c7f91f1bfc00945f42ba8ebd34e55b08` |
| TLSH | `T197D31909BF610FFBD86FDD3746A80A0625CC655722A43B797674D828F60B60B4DE38B4` |
| SSDEEP | `1536:JUgQJA4q1lp0s00n0rGlSQC2O+WUfm/lsJBCxQnTc+z56mxbYeD72ckVoDhsBZ4l:KJA6l+MQCgslatz32ciBml` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_bce491c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bce491c320d230753878ad66381a4c4dd7490430defae8a0f8f8745b945be131"
    family = "Mirai"
    file_name = "jklmpsl"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:10"
  condition:
    hash.sha256(0, filesize) == "bce491c320d230753878ad66381a4c4dd7490430defae8a0f8f8745b945be131"
}
```

### Sample 95: `66e0d182eb051f03`

| Field | Value |
|---|---|
| SHA-256 | `66e0d182eb051f03e3d019c71e929c7f41b780255507a184230afaac4c4771f6` |
| Family label | `Mirai` |
| File name | `nklx86` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37a20389094ee7359b8f055caa48a866` |
| SHA-1 | `79aab377593e388eb5e70e309cfccd2d786873f5` |
| SHA-256 | `66e0d182eb051f03e3d019c71e929c7f41b780255507a184230afaac4c4771f6` |
| SHA3-384 | `4f2870e71009d829c4c8b1be4a734acb7aa15b58036c61c81b687d3e109cb9de272a0b00511b0ada76aa5358fd688df5` |
| TLSH | `T11B837CC8D2C3D4F5E8120571907BF7338A76E63A0164DA97D7A8BD36EC22512E62639C` |
| TELFHASH | `t14d410bfa1fa908e873c0ac42e11f69211d2a577b29607aa315f35a3432dfd45927ad3c` |
| SSDEEP | `1536:rNCC5EO3CxTv4Nq4/C4N10/U9LoFmOuyArrx23RPcmZ5C5PF:r849v0/UdoVunrQPzHM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_66e0d182
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66e0d182eb051f03e3d019c71e929c7f41b780255507a184230afaac4c4771f6"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:09"
  condition:
    hash.sha256(0, filesize) == "66e0d182eb051f03e3d019c71e929c7f41b780255507a184230afaac4c4771f6"
}
```

### Sample 96: `ca2be38afe66e4f6`

| Field | Value |
|---|---|
| SHA-256 | `ca2be38afe66e4f68df4710b6dc1cf8ede937379f2a02594601c83e952dbcc47` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76fc1f8b5cc5125443bf4770dbf074d8` |
| SHA-1 | `c7cef31169a9992fc714fabe56df11478821ce6f` |
| SHA-256 | `ca2be38afe66e4f68df4710b6dc1cf8ede937379f2a02594601c83e952dbcc47` |
| SHA3-384 | `3d8aa925c355474c41d76ebb9ddd6b4876f1836ad21e30b68444f47ffc62d86c594f6fa56a9d18fe6d0506e718d58c24` |
| TLSH | `T103A36CE6F400DD7EF80AD73785A70505B271A7910AC31F36A267B867BD361E80973E86` |
| SSDEEP | `3072:E2sjT6Kn2Apbc1KCgQ9Raw0fBdC4/r+K+:BsjuKtw1DDKfBdC0r7+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_ca2be38a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca2be38afe66e4f68df4710b6dc1cf8ede937379f2a02594601c83e952dbcc47"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:07"
  condition:
    hash.sha256(0, filesize) == "ca2be38afe66e4f68df4710b6dc1cf8ede937379f2a02594601c83e952dbcc47"
}
```

### Sample 97: `bca408613f2fa637`

| Field | Value |
|---|---|
| SHA-256 | `bca408613f2fa637f4e3f57dd16d71fe71d3bbcc5fdb4663f37c538f328d8b91` |
| Family label | `unknown` |
| File name | `bca408613f2fa637.jar` |
| File type | `jar` |
| First seen | `2026-12-26 02:38:05` |
| Reporter | `ph4ntom_rev` |
| Tags | `jar, SilentNet, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cfea943e1f89bcecfec83e81fcadfb3d` |
| SHA-1 | `88237a6ca7e2981ed52972c0ce3a799057176a0c` |
| SHA-256 | `bca408613f2fa637f4e3f57dd16d71fe71d3bbcc5fdb4663f37c538f328d8b91` |
| SHA3-384 | `c928f114b2415271305458f8fd17c383fb58b7373e29ec6fd6ccff6e5a9287047497a5bf6f8e557aabe606d03a2f7b47` |
| TLSH | `T17172BE1D2CF5952DE123C83B807646D5EA45A08D8998D38FA261616A6CF462F0F27FCE` |
| SSDEEP | `384:y5PW8cnxrot3ngvs51sfQbyk+UXkwPNohwaD+v/1BOz+TpTmfF:y5PW8cnV8nn5iJUU4uhD+Hr0yTA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_bca40861
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bca408613f2fa637f4e3f57dd16d71fe71d3bbcc5fdb4663f37c538f328d8b91"
    family = "unknown"
    file_name = "bca408613f2fa637.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:38:05"
  condition:
    hash.sha256(0, filesize) == "bca408613f2fa637f4e3f57dd16d71fe71d3bbcc5fdb4663f37c538f328d8b91"
}
```

### Sample 98: `095cd35940d651a3`

| Field | Value |
|---|---|
| SHA-256 | `095cd35940d651a3694c319b8799c01c44fc75752537471f3e0ba1f645b984b6` |
| Family label | `Mirai` |
| File name | `x64_legacy` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `44010afacbd2b73ead8b0849849375da` |
| SHA-1 | `ececa6309e315de3ccd30e0c53625aba3f0f2adc` |
| SHA-256 | `095cd35940d651a3694c319b8799c01c44fc75752537471f3e0ba1f645b984b6` |
| SHA3-384 | `02975c75cf5588b0e2c514bd7c90c88a1d6f14bd4328dd4c2ca5e1afdf0a570baf57add0cb4c4f67c76a6cb744310171` |
| TLSH | `T1A4735B03B58290FDD19AC17487ABD627EA72FC5922247A6F6784BE312E35F203B0D751` |
| TELFHASH | `t1753144b2195a68a4b3fbbab37301d1752c7b0da150d131ead0f2a0f5cf65b410e72863` |
| SSDEEP | `1536:r664ugORmkPYNPMtGIF8lWbNetOuZb9eeforU8N:O6jgOWjI6lWbMw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_095cd359
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "095cd35940d651a3694c319b8799c01c44fc75752537471f3e0ba1f645b984b6"
    family = "Mirai"
    file_name = "x64_legacy"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:04"
  condition:
    hash.sha256(0, filesize) == "095cd35940d651a3694c319b8799c01c44fc75752537471f3e0ba1f645b984b6"
}
```

### Sample 99: `baf198d17ff91ab1`

| Field | Value |
|---|---|
| SHA-256 | `baf198d17ff91ab1c6d56756ac761fec5ac5b6e9bac7cd3f172211f5bae7f5a7` |
| Family label | `Mirai` |
| File name | `nklsh4` |
| File type | `elf` |
| First seen | `2026-12-26 02:38:01` |
| Reporter | `ph4ntom_rev` |
| Tags | `elf, Mirai, SH4, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `03c1e980e3327e6a6e90d4b3c65f92d8` |
| SHA-1 | `a8ad1380a93b173cae3450ceaaae12ab1a2ec41a` |
| SHA-256 | `baf198d17ff91ab1c6d56756ac761fec5ac5b6e9bac7cd3f172211f5bae7f5a7` |
| SHA3-384 | `da4d9a0df39f70d407eb4b8b92ba36face426c6fb4b690b1af0c4b5229d266103b88fa2cf7b26484f2bd76b20b42e34e` |
| TLSH | `T13883AE23D5B92E48D41D55B4B0A1CF7D4B13A4A483671DFAA4E6C66D80C3EE8F2463F8` |
| SSDEEP | `1536:fmLNPTJt64KQ/6LDnd1TiZEGKKLA157pgdKCdLhF:fmLvt64J/63nd1ThGNL4GdKWF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_baf198d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "baf198d17ff91ab1c6d56756ac761fec5ac5b6e9bac7cd3f172211f5bae7f5a7"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:01"
  condition:
    hash.sha256(0, filesize) == "baf198d17ff91ab1c6d56756ac761fec5ac5b6e9bac7cd3f172211f5bae7f5a7"
}
```

### Sample 100: `b7f35b62d6b8ce8a`

| Field | Value |
|---|---|
| SHA-256 | `b7f35b62d6b8ce8af6c4b207b646dafe667f67b5b5f48081cff4dc6f6a5438cf` |
| Family label | `SilentNet` |
| File name | `b7f35b62d6b8ce8a.jar` |
| File type | `jar` |
| First seen | `2026-12-26 02:37:56` |
| Reporter | `ph4ntom_rev` |
| Tags | `jar, SilentNet, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a2fe7f7b0c8e6048244f8c141157d460` |
| SHA-1 | `62400871c6de852d40e39e967fdf3515b4bbcbdd` |
| SHA-256 | `b7f35b62d6b8ce8af6c4b207b646dafe667f67b5b5f48081cff4dc6f6a5438cf` |
| SHA3-384 | `b5515560bd5829b6253b8be3b71caf12cc9390e8039abc6caed9b70501bb95a048261443b33dd95f56468b7d08b89005` |
| TLSH | `T1EA56337D8206B40BB602D7FDC441AB72CC8F68C672E2B74917DCB582DD1E18A6DC19A9` |
| SSDEEP | `98304:HUQ0NsPer5ZT76rL//oOL+dmb8wzzIzlRxdEOaJrAVVK/7qkZRs856UcQ:0SmZf6vXoOLpvIZRx9aJMVm7qkZRj56k` |

#### Technical Assessment

- The sample is tracked as `SilentNet` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SilentNet_100_b7f35b62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7f35b62d6b8ce8af6c4b207b646dafe667f67b5b5f48081cff4dc6f6a5438cf"
    family = "SilentNet"
    file_name = "b7f35b62d6b8ce8a.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:37:56"
  condition:
    hash.sha256(0, filesize) == "b7f35b62d6b8ce8af6c4b207b646dafe667f67b5b5f48081cff4dc6f6a5438cf"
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
 * Generated: 2026-12-26T06:11:51.102554+00:00
 */

rule MalwareBazaar_unknown_001_623b3e6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "623b3e6b11922cd497d557d83f0319e11ded966e9d80bfce8ff79c886d0a27d1"
    family = "unknown"
    file_name = "armv5"
    file_type = "elf"
    first_seen = "2026-12-26 05:56:21"
  condition:
    hash.sha256(0, filesize) == "623b3e6b11922cd497d557d83f0319e11ded966e9d80bfce8ff79c886d0a27d1"
}

rule MalwareBazaar_unknown_002_824fa95e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "824fa95e4949da21377d027a2d666869d90c2cf744d3c2add8a43ed53fe2dc00"
    family = "unknown"
    file_name = "armv6"
    file_type = "elf"
    first_seen = "2026-12-26 05:56:18"
  condition:
    hash.sha256(0, filesize) == "824fa95e4949da21377d027a2d666869d90c2cf744d3c2add8a43ed53fe2dc00"
}

rule MalwareBazaar_unknown_003_9f986a28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f986a285364ba5540d83b5bf84e65dfa0408bd23786a1cac2bb4672c2611c99"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-26 05:56:16"
  condition:
    hash.sha256(0, filesize) == "9f986a285364ba5540d83b5bf84e65dfa0408bd23786a1cac2bb4672c2611c99"
}

rule MalwareBazaar_unknown_004_af3b2efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af3b2efefd0d7a31ce7e61e37e1e6ef5640a2ee99dcde0eff1fa63cb09e4e721"
    family = "unknown"
    file_name = "macho_af3b2efefd0d.bin"
    file_type = "macho"
    first_seen = "2026-12-26 05:26:21"
  condition:
    hash.sha256(0, filesize) == "af3b2efefd0d7a31ce7e61e37e1e6ef5640a2ee99dcde0eff1fa63cb09e4e721"
}

rule MalwareBazaar_unknown_005_70c811bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0"
    family = "unknown"
    file_name = "70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0.apk"
    file_type = "apk"
    first_seen = "2026-12-26 04:51:19"
  condition:
    hash.sha256(0, filesize) == "70c811bdc998122f147339ef314602652b37cc833cfe8e1b4dfd9c3dce9daaf0"
}

rule MalwareBazaar_unknown_006_47f8be2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8"
    family = "unknown"
    file_name = "47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8"
    file_type = "sh"
    first_seen = "2026-12-26 04:28:03"
  condition:
    hash.sha256(0, filesize) == "47f8be2d606929321b64b9b6690e4790aa815e1db11b90ce6239befeed6dcdd8"
}

rule MalwareBazaar_Mirai_007_1f5aea83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a"
    family = "Mirai"
    file_name = "1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:59"
  condition:
    hash.sha256(0, filesize) == "1f5aea83b9f682048582b7f05d4d87e00f549d8890e36714f70c3203f851219a"
}

rule MalwareBazaar_Mirai_008_616dd65d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c"
    family = "Mirai"
    file_name = "616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:55"
  condition:
    hash.sha256(0, filesize) == "616dd65dc95a4efaec07a2d4126e16f6cdd10b4c014c6ba526f76a0d782cfa1c"
}

rule MalwareBazaar_Mirai_009_84153558
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c"
    family = "Mirai"
    file_name = "84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:50"
  condition:
    hash.sha256(0, filesize) == "84153558fc703c2557538ed09c3760129c10af3393fa99f8af22335f86b5928c"
}

rule MalwareBazaar_Mirai_010_212a82ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34"
    family = "Mirai"
    file_name = "212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:46"
  condition:
    hash.sha256(0, filesize) == "212a82ec5875f50536ac94c2fea33a79c26820101cc44d92fc93bef2f4a99c34"
}

rule MalwareBazaar_Mirai_011_6a43e31b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd"
    family = "Mirai"
    file_name = "6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:42"
  condition:
    hash.sha256(0, filesize) == "6a43e31b95f094a66903abd1f93d5d3dfd3c152780476bff5c2071ee680ea0cd"
}

rule MalwareBazaar_Mirai_012_db3b69ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7"
    family = "Mirai"
    file_name = "db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:38"
  condition:
    hash.sha256(0, filesize) == "db3b69ecbb8a58c9ede320a5aac8699c3f4f036adfce77e3ea4aa3852718bae7"
}

rule MalwareBazaar_Mirai_013_54800b12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d"
    family = "Mirai"
    file_name = "54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:33"
  condition:
    hash.sha256(0, filesize) == "54800b128c8d2dc9782c85c327ca12b1cc1a28824dd75b5407be54200790f08d"
}

rule MalwareBazaar_Mirai_014_0333e42b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463"
    family = "Mirai"
    file_name = "0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:30"
  condition:
    hash.sha256(0, filesize) == "0333e42b1096aa3b2e8eb6c1097339660c6eb9ec8caf5a2aa6a7f13119369463"
}

rule MalwareBazaar_unknown_015_8727b215
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5"
    family = "unknown"
    file_name = "8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5"
    file_type = "elf"
    first_seen = "2026-12-26 04:27:26"
  condition:
    hash.sha256(0, filesize) == "8727b2159804eda1319f826ee24ef0aef620c21368262f611687ac69b30d68d5"
}

rule MalwareBazaar_unknown_016_c0b8e918
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0b8e91846727f9f873d422b7201beab0737add8ee866beea4fe9a938664568a"
    family = "unknown"
    file_name = "macho_c0b8e9184672.bin"
    file_type = "macho"
    first_seen = "2026-12-26 04:26:32"
  condition:
    hash.sha256(0, filesize) == "c0b8e91846727f9f873d422b7201beab0737add8ee866beea4fe9a938664568a"
}

rule MalwareBazaar_unknown_017_983b47be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3"
    family = "unknown"
    file_name = "386"
    file_type = "elf"
    first_seen = "2026-12-26 04:17:57"
  condition:
    hash.sha256(0, filesize) == "983b47be9428cec6986d3756747d0183c260f0344754383c29f06f115c037af3"
}

rule MalwareBazaar_Mirai_018_e898bb9d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e"
    family = "Mirai"
    file_name = "e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e"
    file_type = "elf"
    first_seen = "2026-12-26 04:11:31"
  condition:
    hash.sha256(0, filesize) == "e898bb9dedc85741927bb7e5ed853673a371c09237c01ba051a3976d049a2e3e"
}

rule MalwareBazaar_Mirai_019_a9cdf740
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676"
    family = "Mirai"
    file_name = "a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676"
    file_type = "elf"
    first_seen = "2026-12-26 04:11:07"
  condition:
    hash.sha256(0, filesize) == "a9cdf7403c782e21946fdf378adb5b5df6ce236717d9b546e940dc7abed24676"
}

rule MalwareBazaar_Mirai_020_355c1e9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956"
    family = "Mirai"
    file_name = "355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956"
    file_type = "elf"
    first_seen = "2026-12-26 04:10:25"
  condition:
    hash.sha256(0, filesize) == "355c1e9a8c24c3f2ab8eca30b8e0e4d30e72550367c9e1314b8efddc3682d956"
}

rule MalwareBazaar_Mirai_021_05f0be3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e"
    family = "Mirai"
    file_name = "05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e"
    file_type = "elf"
    first_seen = "2026-12-26 04:09:58"
  condition:
    hash.sha256(0, filesize) == "05f0be3cedb43f5e626272a3233ff704d73727a26b3485033661f3aae7f6243e"
}

rule MalwareBazaar_Mirai_022_2c99ddb2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c"
    family = "Mirai"
    file_name = "2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c"
    file_type = "elf"
    first_seen = "2026-12-26 04:09:26"
  condition:
    hash.sha256(0, filesize) == "2c99ddb27c99860e1bd45307b5cbb185c7b1f91cebd52f3e245558474fd3308c"
}

rule MalwareBazaar_Mirai_023_d41e9aab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43"
    family = "Mirai"
    file_name = "d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43"
    file_type = "elf"
    first_seen = "2026-12-26 03:39:27"
  condition:
    hash.sha256(0, filesize) == "d41e9aab66b4515769102091b6d6e2973d435cf1ec8119642648721f0c6eba43"
}

rule MalwareBazaar_Mirai_024_574eaaa2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c"
    family = "Mirai"
    file_name = "574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c"
    file_type = "elf"
    first_seen = "2026-12-26 03:38:47"
  condition:
    hash.sha256(0, filesize) == "574eaaa229523c196c85cfe713cf1063af63b4018b1fb39da70c17ef72a3400c"
}

rule MalwareBazaar_Mirai_025_35485569
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064"
    family = "Mirai"
    file_name = "3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064"
    file_type = "elf"
    first_seen = "2026-12-26 03:38:20"
  condition:
    hash.sha256(0, filesize) == "3548556999cdc5ae27bbec34da3d706ed9507ee08e730be428be203f4e86f064"
}

rule MalwareBazaar_Snowlight_026_b92481e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b92481e8b94e6c490b97d4fd49bfc2ac9618f23705ddccafece1b6601b3f8374"
    family = "Snowlight"
    file_name = "b92481e8b94e6c49.bin"
    file_type = "elf"
    first_seen = "2026-12-26 03:24:28"
  condition:
    hash.sha256(0, filesize) == "b92481e8b94e6c490b97d4fd49bfc2ac9618f23705ddccafece1b6601b3f8374"
}

rule MalwareBazaar_unknown_027_6fd31c11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6fd31c111df6d9f87084541bdd110ffba52a5739c2a86ff0ec4126536a25bb13"
    family = "unknown"
    file_name = "6fd31c111df6d9f8.bin"
    file_type = "elf"
    first_seen = "2026-12-26 03:24:19"
  condition:
    hash.sha256(0, filesize) == "6fd31c111df6d9f87084541bdd110ffba52a5739c2a86ff0ec4126536a25bb13"
}

rule MalwareBazaar_WannaCry_028_7b8749dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3"
    family = "WannaCry"
    file_name = "7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3"
    file_type = "dll"
    first_seen = "2026-12-26 03:19:51"
  condition:
    hash.sha256(0, filesize) == "7b8749dd344ddf31957170efc80a2182fa53414436e09b169a99f404bd88ffa3"
}

rule MalwareBazaar_ConnectWise_029_e67581fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648"
    family = "ConnectWise"
    file_name = "e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:19:35"
  condition:
    hash.sha256(0, filesize) == "e67581fb4f81b18c8092c08a3b4cf24d9a3b23c4011fa399fdacdfa106d03648"
}

rule MalwareBazaar_Snowlight_030_0a1ca7ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583"
    family = "Snowlight"
    file_name = "0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:19:24"
  condition:
    hash.sha256(0, filesize) == "0a1ca7adc9e351b01eae9b0878a2b32e272c256dec9d347c0d2d4ebe32039583"
}

rule MalwareBazaar_unknown_031_c8e4c013
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8e4c013dc3bd0d5e6e7ab4178ab0d55e02821b73c5ff505b02af944f792bb98"
    family = "unknown"
    file_name = "macho_c8e4c013dc3b.bin"
    file_type = "macho"
    first_seen = "2026-12-26 03:16:09"
  condition:
    hash.sha256(0, filesize) == "c8e4c013dc3bd0d5e6e7ab4178ab0d55e02821b73c5ff505b02af944f792bb98"
}

rule MalwareBazaar_Snowlight_032_c8901ac4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7"
    family = "Snowlight"
    file_name = "c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:08:29"
  condition:
    hash.sha256(0, filesize) == "c8901ac44de429a499cd69517fc1074014b8301df24ffe862d79832291acfcd7"
}

rule MalwareBazaar_Snowlight_033_fc606b6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa"
    family = "Snowlight"
    file_name = "fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:08:24"
  condition:
    hash.sha256(0, filesize) == "fc606b6a78b3aefcea07007f87d6c318e900e845c69663553e87f0ecfcec60fa"
}

rule MalwareBazaar_unknown_034_1f35fa40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6"
    family = "unknown"
    file_name = "1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:08:17"
  condition:
    hash.sha256(0, filesize) == "1f35fa407ef66df958ae617b47a502482713823abd8173e16a192201d58023e6"
}

rule MalwareBazaar_unknown_035_de57cd96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de57cd96350d4118ef3cdb7023b922703179e7a27c6b6d61f92e8ed2bf003b35"
    family = "unknown"
    file_name = "stage3_de57cd96.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:08:02"
  condition:
    hash.sha256(0, filesize) == "de57cd96350d4118ef3cdb7023b922703179e7a27c6b6d61f92e8ed2bf003b35"
}

rule MalwareBazaar_unknown_036_f835ebf0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f835ebf087ffee6ed27f1e393dae69418eb9ca5920cde9e19b81ccc2b7cd2b56"
    family = "unknown"
    file_name = "Setup_f835ebf0.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:07:49"
  condition:
    hash.sha256(0, filesize) == "f835ebf087ffee6ed27f1e393dae69418eb9ca5920cde9e19b81ccc2b7cd2b56"
}

rule MalwareBazaar_VShell_037_a446fb3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116"
    family = "VShell"
    file_name = "a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:06:48"
  condition:
    hash.sha256(0, filesize) == "a446fb3dc0700e10b24c03771e017dca8f35144812a6ab4a95998a47c6232116"
}

rule MalwareBazaar_VShell_038_216da9f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46"
    family = "VShell"
    file_name = "216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:06:43"
  condition:
    hash.sha256(0, filesize) == "216da9f6cefeb03a2b5f2ad7776c28172e311c2c1d9520a14890cc2cb24fbf46"
}

rule MalwareBazaar_Snowlight_039_bbeb8167
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75"
    family = "Snowlight"
    file_name = "bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:04:18"
  condition:
    hash.sha256(0, filesize) == "bbeb8167b519b9114874aa03a17bb46fa85818aa44867bcddcaa94fab19b1e75"
}

rule MalwareBazaar_SNOWLIGHT_040_957ab5d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0"
    family = "SNOWLIGHT"
    file_name = "957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0.bin"
    file_type = "macho"
    first_seen = "2026-12-26 03:04:14"
  condition:
    hash.sha256(0, filesize) == "957ab5d9cbc34c0a521073dd3f2b7d2fd105b4f9b853557f682e0238b14331f0"
}

rule MalwareBazaar_Snowlight_041_7c4d37ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376"
    family = "Snowlight"
    file_name = "7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:04:09"
  condition:
    hash.sha256(0, filesize) == "7c4d37ea843b7bb0d3ac16ed76809eb75662c529a5846f808ec355ab5a46e376"
}

rule MalwareBazaar_SNOWLIGHT_042_1eafd481
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484"
    family = "SNOWLIGHT"
    file_name = "1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484.bin"
    file_type = "macho"
    first_seen = "2026-12-26 03:03:23"
  condition:
    hash.sha256(0, filesize) == "1eafd481ceb558a4567cfaecf2a05e23e5e68f7d2e495b70f4def84475e6d484"
}

rule MalwareBazaar_Mirai_043_9bd8a852
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359"
    family = "Mirai"
    file_name = "9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:03:18"
  condition:
    hash.sha256(0, filesize) == "9bd8a852a44e9d7e6bd73acf0a35c049f36f8c7e4c0e70197bcbfc4ea0851359"
}

rule MalwareBazaar_Snowlight_044_f5a4d29d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc"
    family = "Snowlight"
    file_name = "f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:03:12"
  condition:
    hash.sha256(0, filesize) == "f5a4d29dcc9ca60b3e33272254228c9fe7f431b8d0d3c37dd3c47d329ef9eadc"
}

rule MalwareBazaar_VShell_045_475d9d29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4"
    family = "VShell"
    file_name = "475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4.exe"
    file_type = "exe"
    first_seen = "2026-12-26 03:03:08"
  condition:
    hash.sha256(0, filesize) == "475d9d29fb6ca96e236e11bbeb696a05e2fc135571ae0d91889cdf507e20dcd4"
}

rule MalwareBazaar_Snowlight_046_d494aa55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51"
    family = "Snowlight"
    file_name = "d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51.elf"
    file_type = "elf"
    first_seen = "2026-12-26 03:01:38"
  condition:
    hash.sha256(0, filesize) == "d494aa553f1f95d32cd106d3663d3a7747e6d9b650e13931f1fc53cb34a78f51"
}

rule MalwareBazaar_Mirai_047_9b69de0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b"
    family = "Mirai"
    file_name = "9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:59:09"
  condition:
    hash.sha256(0, filesize) == "9b69de0c5aea903889bf7f50330b6ff9aab3ba93d23a7c4bbcd4f49c0c8e827b"
}

rule MalwareBazaar_VShell_048_1b634264
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a"
    family = "VShell"
    file_name = "1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:58:27"
  condition:
    hash.sha256(0, filesize) == "1b634264c62a7e556c56041f24d3312357547612ec476622c70c7500446fdd7a"
}

rule MalwareBazaar_Mirai_049_b51823ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d"
    family = "Mirai"
    file_name = "b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:58:22"
  condition:
    hash.sha256(0, filesize) == "b51823ce14da5d0cb7a26dc18f1dcde0cceea643da1265e30159bad0f8ba366d"
}

rule MalwareBazaar_unknown_050_abbadb5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98"
    family = "unknown"
    file_name = "abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:58:17"
  condition:
    hash.sha256(0, filesize) == "abbadb5f663b1f6941a20f28580cf13d4938402ec03e3514a927abe8c3e0cc98"
}

rule MalwareBazaar_unknown_051_66a821ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0"
    family = "unknown"
    file_name = "66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:58:13"
  condition:
    hash.sha256(0, filesize) == "66a821aea1d86a863c8a1bd758422e7389d91fdd557379705d7e6bb45208b6c0"
}

rule MalwareBazaar_SNOWLIGHT_052_db800d1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd"
    family = "SNOWLIGHT"
    file_name = "db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd.bin"
    file_type = "macho"
    first_seen = "2026-12-26 02:58:08"
  condition:
    hash.sha256(0, filesize) == "db800d1f26800f0dcb9b06be60165ef2fcb9c5fc12505747908484649cacaedd"
}

rule MalwareBazaar_unknown_053_ba0387ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c"
    family = "unknown"
    file_name = "ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:57:25"
  condition:
    hash.sha256(0, filesize) == "ba0387ee8c064ff5720d8d60e3e26938ff76d3c5759cf720137630454d25db6c"
}

rule MalwareBazaar_unknown_054_17361f90
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9"
    family = "unknown"
    file_name = "17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:57:20"
  condition:
    hash.sha256(0, filesize) == "17361f900458cb2f7aac3af5bb421ccb36282f0131be73295e5f26b6f63e1ca9"
}

rule MalwareBazaar_VShell_055_1f54675c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445"
    family = "VShell"
    file_name = "1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:57:15"
  condition:
    hash.sha256(0, filesize) == "1f54675c00b552c177df2c1c4d2f322d77f05ae4b33e6a3084e7c2bf4e149445"
}

rule MalwareBazaar_unknown_056_b63b9726
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69"
    family = "unknown"
    file_name = "b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:57:10"
  condition:
    hash.sha256(0, filesize) == "b63b97264d3d11a7500f78e44efff2ccf5fc1c3d2bb686618bc227608f65ad69"
}

rule MalwareBazaar_unknown_057_e7b83665
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c"
    family = "unknown"
    file_name = "e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c"
    file_type = "apk"
    first_seen = "2026-12-26 02:55:29"
  condition:
    hash.sha256(0, filesize) == "e7b8366544054b3f1159a1ea26d6d6bb6195d0b0cc032b8fb9f81f34e6efc81c"
}

rule MalwareBazaar_unknown_058_237786ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b"
    family = "unknown"
    file_name = "237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b"
    file_type = "apk"
    first_seen = "2026-12-26 02:55:25"
  condition:
    hash.sha256(0, filesize) == "237786ae3efc1794aff2f4db797fd619dd55a7333dfcc67f967802aef3452d8b"
}

rule MalwareBazaar_ConnectWise_059_439bc340
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06"
    family = "ConnectWise"
    file_name = "439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:54:19"
  condition:
    hash.sha256(0, filesize) == "439bc34053203536a0bd6a846bf9356e8995afe4b48d067f85ecb4a5d3c98c06"
}

rule MalwareBazaar_Blackmoon_060_a3afa69b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a"
    family = "Blackmoon"
    file_name = "a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:54:11"
  condition:
    hash.sha256(0, filesize) == "a3afa69bb4b887d6dcfe64116d0b67b1bc28b04702fce181d49eb70bee1f139a"
}

rule MalwareBazaar_unknown_061_d00b125d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958"
    family = "unknown"
    file_name = "d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958.msi"
    file_type = "msi"
    first_seen = "2026-12-26 02:53:08"
  condition:
    hash.sha256(0, filesize) == "d00b125dfdf652b3339777abb7add96a1cdc76de6ddd19567bf29f45b6bcb958"
}

rule MalwareBazaar_Mirai_062_42131c29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42131c2962273a23574c2577c3508f309de26756c335bbab913b51606bc4f144"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-26 02:50:04"
  condition:
    hash.sha256(0, filesize) == "42131c2962273a23574c2577c3508f309de26756c335bbab913b51606bc4f144"
}

rule MalwareBazaar_ConnectWise_063_8241b5b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38"
    family = "ConnectWise"
    file_name = "8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38.msi"
    file_type = "msi"
    first_seen = "2026-12-26 02:48:18"
  condition:
    hash.sha256(0, filesize) == "8241b5b5ae4b45a98138e9405d48b6a141de6e6414a6fd0b2d281c2d716e7e38"
}

rule MalwareBazaar_Snowlight_064_1c8baeed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34"
    family = "Snowlight"
    file_name = "1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34.elf"
    file_type = "elf"
    first_seen = "2026-12-26 02:48:08"
  condition:
    hash.sha256(0, filesize) == "1c8baeedaada31985e4d21709a96e1b28cdf92929a2e3c8837768c2ae4184e34"
}

rule MalwareBazaar_njrat_065_8786115d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b"
    family = "njrat"
    file_name = "0BC2259737B6586B192D9048D0D8F37D.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:45:10"
  condition:
    hash.sha256(0, filesize) == "8786115dd46f18c46688370d2cb5c8a8c5522e68a039d0369e52bddf406c7e9b"
}

rule MalwareBazaar_Prometei_066_dff100c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dff100c4de10c31522ecbb8404ad25340bbcf8f2f692d95c5184604f67a8e82f"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-26 02:42:03"
  condition:
    hash.sha256(0, filesize) == "dff100c4de10c31522ecbb8404ad25340bbcf8f2f692d95c5184604f67a8e82f"
}

rule MalwareBazaar_SalatStealer_067_18a8606c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18a8606c90149495e1aa460fa5612d76fd1c074be598047f1889901bef41b237"
    family = "SalatStealer"
    file_name = "0dff910b28a7728e1e347345d94d2e02da61431c_carved_embedded_pe_f23d7bfa27.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:41:43"
  condition:
    hash.sha256(0, filesize) == "18a8606c90149495e1aa460fa5612d76fd1c074be598047f1889901bef41b237"
}

rule MalwareBazaar_SilentNet_068_fb2a602a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb2a602a2b657e639190f93c05e2b7224707a86910fa22bb379b43bd5a167142"
    family = "SilentNet"
    file_name = "fb2a602a2b657e63.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:41:05"
  condition:
    hash.sha256(0, filesize) == "fb2a602a2b657e639190f93c05e2b7224707a86910fa22bb379b43bd5a167142"
}

rule MalwareBazaar_unknown_069_f8924d5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8924d5ee0f2713a1d4497a3f204c5c1cf28be270c2e6aaed1ed1f29643809a1"
    family = "unknown"
    file_name = "f8924d5ee0f2713a.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:40:59"
  condition:
    hash.sha256(0, filesize) == "f8924d5ee0f2713a1d4497a3f204c5c1cf28be270c2e6aaed1ed1f29643809a1"
}

rule MalwareBazaar_unknown_070_f57c39eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f57c39eb94e894373f8a15715edcabb196e6d21a1c823f9e85775d7cf0944dd9"
    family = "unknown"
    file_name = "f57c39eb94e89437.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:40:52"
  condition:
    hash.sha256(0, filesize) == "f57c39eb94e894373f8a15715edcabb196e6d21a1c823f9e85775d7cf0944dd9"
}

rule MalwareBazaar_SalatStealer_071_f2d1ad3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced"
    family = "SalatStealer"
    file_name = "f2d1ad3aae9c0076.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:40:47"
  condition:
    hash.sha256(0, filesize) == "f2d1ad3aae9c0076a758af6f77510d06c3e6a67ded29a69b06f41201f506eced"
}

rule MalwareBazaar_RustyStealer_072_f23d7bfa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f23d7bfa275108fc4bcd705b80faea780cf2e6d01dccd416c32213c122ffff89"
    family = "RustyStealer"
    file_name = "0dff910b28a7728e1e347345d94d2e02da61431c_carved_embedded_pe_f23d7bfa27.exe"
    file_type = "exe"
    first_seen = "2026-12-26 02:40:24"
  condition:
    hash.sha256(0, filesize) == "f23d7bfa275108fc4bcd705b80faea780cf2e6d01dccd416c32213c122ffff89"
}

rule MalwareBazaar_Mirai_073_f1dad76b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1dad76b0f3eabb9fb015603164833e9845cbc79585fd52668ec308334bc060a"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-26 02:40:18"
  condition:
    hash.sha256(0, filesize) == "f1dad76b0f3eabb9fb015603164833e9845cbc79585fd52668ec308334bc060a"
}

rule MalwareBazaar_Mirai_074_efc4126c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efc4126c4708cae78a903cb22ec00235eecf875b5baff9e472f4110117bb81a7"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-26 02:40:13"
  condition:
    hash.sha256(0, filesize) == "efc4126c4708cae78a903cb22ec00235eecf875b5baff9e472f4110117bb81a7"
}

rule MalwareBazaar_unknown_075_edd25b57
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "edd25b57727d7230d41568615e5be94961e69b301e72c5251a88244c697ddafb"
    family = "unknown"
    file_name = "edd25b57727d7230.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:40:07"
  condition:
    hash.sha256(0, filesize) == "edd25b57727d7230d41568615e5be94961e69b301e72c5251a88244c697ddafb"
}

rule MalwareBazaar_Mirai_076_eb66ff2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb66ff2dda534f44c104ee5e0feef9de205a537440eefbbb364ef182e125d654"
    family = "Mirai"
    file_name = "bot"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:59"
  condition:
    hash.sha256(0, filesize) == "eb66ff2dda534f44c104ee5e0feef9de205a537440eefbbb364ef182e125d654"
}

rule MalwareBazaar_Mirai_077_eab38384
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eab38384b1d75dff9a7108706ba06b2eef6c38cb5a6f78b8c74a7012a9873330"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:54"
  condition:
    hash.sha256(0, filesize) == "eab38384b1d75dff9a7108706ba06b2eef6c38cb5a6f78b8c74a7012a9873330"
}

rule MalwareBazaar_Mirai_078_e8abd846
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8abd84681ce12f65dcdc71e54865d4d612833214915f292a1dcb741fc407d6f"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:49"
  condition:
    hash.sha256(0, filesize) == "e8abd84681ce12f65dcdc71e54865d4d612833214915f292a1dcb741fc407d6f"
}

rule MalwareBazaar_unknown_079_e8a15df5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8a15df594ff303680a05e3409a253a77b828436b0349388be613a619c854c37"
    family = "unknown"
    file_name = "e8a15df594ff3036.apk"
    file_type = "apk"
    first_seen = "2026-12-26 02:39:43"
  condition:
    hash.sha256(0, filesize) == "e8a15df594ff303680a05e3409a253a77b828436b0349388be613a619c854c37"
}

rule MalwareBazaar_Mirai_080_e856a66f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e856a66f553090e600679f5a74187a9af4da1b80e5465c6794c95f39fe0ebee6"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:34"
  condition:
    hash.sha256(0, filesize) == "e856a66f553090e600679f5a74187a9af4da1b80e5465c6794c95f39fe0ebee6"
}

rule MalwareBazaar_GodPotato_081_e7bea68d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377"
    family = "GodPotato"
    file_name = "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9.dll"
    file_type = "dll"
    first_seen = "2026-12-26 02:39:27"
  condition:
    hash.sha256(0, filesize) == "e7bea68d7ee0b08f254b920dc8778c4c68a7202bd93668f9a061e940943c1377"
}

rule MalwareBazaar_SilentNet_082_dd72fbdb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd72fbdb327f046f33f18b85845c6e9a63f3ff0e571ffc101909f96a99eea837"
    family = "SilentNet"
    file_name = "dd72fbdb327f046f.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:39:21"
  condition:
    hash.sha256(0, filesize) == "dd72fbdb327f046f33f18b85845c6e9a63f3ff0e571ffc101909f96a99eea837"
}

rule MalwareBazaar_unknown_083_dc00d099
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc00d099541619de9a82367e573062f23eac8a4f0cb5603a0fe42257233e3a02"
    family = "unknown"
    file_name = "dc00d099541619de.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:39:15"
  condition:
    hash.sha256(0, filesize) == "dc00d099541619de9a82367e573062f23eac8a4f0cb5603a0fe42257233e3a02"
}

rule MalwareBazaar_unknown_084_db4f2205
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db4f2205ac993c4860a38f26f8256f55686ba360bf048624a943524ff9a961b4"
    family = "unknown"
    file_name = "db4f2205ac993c48.apk"
    file_type = "apk"
    first_seen = "2026-12-26 02:39:08"
  condition:
    hash.sha256(0, filesize) == "db4f2205ac993c4860a38f26f8256f55686ba360bf048624a943524ff9a961b4"
}

rule MalwareBazaar_Prometei_085_e126d554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e126d554b606b95de8e4efbded52d8d511b756c6a2cb1737633e5ef3d4b1bf1c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-26 02:39:06"
  condition:
    hash.sha256(0, filesize) == "e126d554b606b95de8e4efbded52d8d511b756c6a2cb1737633e5ef3d4b1bf1c"
}

rule MalwareBazaar_unknown_086_db4be0a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db4be0a00e6aebb966322ca21357c44a6d5bb7cae1514e70e83db4046ef811fd"
    family = "unknown"
    file_name = "db4be0a00e6aebb9.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:38:58"
  condition:
    hash.sha256(0, filesize) == "db4be0a00e6aebb966322ca21357c44a6d5bb7cae1514e70e83db4046ef811fd"
}

rule MalwareBazaar_Mirai_087_d6f46730
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6f46730bfe8960a777e2f755e211ed93afd3761db93e112dbb857350ea91e41"
    family = "Mirai"
    file_name = "gay.arm7"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:51"
  condition:
    hash.sha256(0, filesize) == "d6f46730bfe8960a777e2f755e211ed93afd3761db93e112dbb857350ea91e41"
}

rule MalwareBazaar_unknown_088_d5cbd334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5cbd334cbc54c5e8887c10258c71b5296869f2353c37c5564f3ffc763bb8262"
    family = "unknown"
    file_name = "d5cbd334cbc54c5e.apk"
    file_type = "apk"
    first_seen = "2026-12-26 02:38:45"
  condition:
    hash.sha256(0, filesize) == "d5cbd334cbc54c5e8887c10258c71b5296869f2353c37c5564f3ffc763bb8262"
}

rule MalwareBazaar_Mirai_089_d59264c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f12d1e30aaf95b5b29"
    family = "Mirai"
    file_name = "d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f1"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:33"
  condition:
    hash.sha256(0, filesize) == "d59264c0e6df968e52e05ab829dbb7ca23079d8c36f543f12d1e30aaf95b5b29"
}

rule MalwareBazaar_unknown_090_d4316860
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4316860c54bc2660be43d3127c4f4a6ac8ded6f22d5ffa3f9a018dd0c55bb47"
    family = "unknown"
    file_name = "d4316860c54bc266.macho"
    file_type = "macho"
    first_seen = "2026-12-26 02:38:30"
  condition:
    hash.sha256(0, filesize) == "d4316860c54bc2660be43d3127c4f4a6ac8ded6f22d5ffa3f9a018dd0c55bb47"
}

rule MalwareBazaar_Mirai_091_d0f39d52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6"
    family = "Mirai"
    file_name = "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf514383"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:22"
  condition:
    hash.sha256(0, filesize) == "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6"
}

rule MalwareBazaar_unknown_092_c1aef4f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1aef4f0c9331e3edc4a47dcde5056bb6bfe5192c82917bf7c65e62d71b0b7ad"
    family = "unknown"
    file_name = "c1aef4f0c9331e3e.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:38:19"
  condition:
    hash.sha256(0, filesize) == "c1aef4f0c9331e3edc4a47dcde5056bb6bfe5192c82917bf7c65e62d71b0b7ad"
}

rule MalwareBazaar_Mirai_093_c0e061b9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e9152308ed5edad3e14316"
    family = "Mirai"
    file_name = "c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e91523"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:14"
  condition:
    hash.sha256(0, filesize) == "c0e061b9767913ebafb4a5b5c8c50f99e4218304d2e9152308ed5edad3e14316"
}

rule MalwareBazaar_Mirai_094_bce491c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bce491c320d230753878ad66381a4c4dd7490430defae8a0f8f8745b945be131"
    family = "Mirai"
    file_name = "jklmpsl"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:10"
  condition:
    hash.sha256(0, filesize) == "bce491c320d230753878ad66381a4c4dd7490430defae8a0f8f8745b945be131"
}

rule MalwareBazaar_Mirai_095_66e0d182
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66e0d182eb051f03e3d019c71e929c7f41b780255507a184230afaac4c4771f6"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:09"
  condition:
    hash.sha256(0, filesize) == "66e0d182eb051f03e3d019c71e929c7f41b780255507a184230afaac4c4771f6"
}

rule MalwareBazaar_Mirai_096_ca2be38a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca2be38afe66e4f68df4710b6dc1cf8ede937379f2a02594601c83e952dbcc47"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:07"
  condition:
    hash.sha256(0, filesize) == "ca2be38afe66e4f68df4710b6dc1cf8ede937379f2a02594601c83e952dbcc47"
}

rule MalwareBazaar_unknown_097_bca40861
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bca408613f2fa637f4e3f57dd16d71fe71d3bbcc5fdb4663f37c538f328d8b91"
    family = "unknown"
    file_name = "bca408613f2fa637.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:38:05"
  condition:
    hash.sha256(0, filesize) == "bca408613f2fa637f4e3f57dd16d71fe71d3bbcc5fdb4663f37c538f328d8b91"
}

rule MalwareBazaar_Mirai_098_095cd359
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "095cd35940d651a3694c319b8799c01c44fc75752537471f3e0ba1f645b984b6"
    family = "Mirai"
    file_name = "x64_legacy"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:04"
  condition:
    hash.sha256(0, filesize) == "095cd35940d651a3694c319b8799c01c44fc75752537471f3e0ba1f645b984b6"
}

rule MalwareBazaar_Mirai_099_baf198d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "baf198d17ff91ab1c6d56756ac761fec5ac5b6e9bac7cd3f172211f5bae7f5a7"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-26 02:38:01"
  condition:
    hash.sha256(0, filesize) == "baf198d17ff91ab1c6d56756ac761fec5ac5b6e9bac7cd3f172211f5bae7f5a7"
}

rule MalwareBazaar_SilentNet_100_b7f35b62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7f35b62d6b8ce8af6c4b207b646dafe667f67b5b5f48081cff4dc6f6a5438cf"
    family = "SilentNet"
    file_name = "b7f35b62d6b8ce8a.jar"
    file_type = "jar"
    first_seen = "2026-12-26 02:37:56"
  condition:
    hash.sha256(0, filesize) == "b7f35b62d6b8ce8af6c4b207b646dafe667f67b5b5f48081cff4dc6f6a5438cf"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
