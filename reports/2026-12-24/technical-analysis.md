# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-24

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 672 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 672 |
| Unique family labels | 13 |
| Unique file types | 7 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 41 |
| Mirai | 30 |
| Prometei | 9 |
| ConnectWise | 5 |
| SNOWLIGHT | 4 |
| Snowlight | 3 |
| MeshAgent | 2 |
| CoinMiner | 1 |
| Gafgyt | 1 |
| OverlordRAT | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 56 |
| exe | 27 |
| macho | 7 |
| sh | 6 |
| msi | 2 |
| dll | 1 |
| zip | 1 |

## Per-Sample Analysis

### Sample 1: `de27028a22abda44`

| Field | Value |
|---|---|
| SHA-256 | `de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2` |
| Family label | `unknown` |
| File name | `de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2` |
| File type | `elf` |
| First seen | `2026-12-24 06:15:32` |
| Reporter | `anonymous` |
| Tags | `elf, mipsel` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e14d5686601ec077102622237353266` |
| SHA-1 | `80e7d21f1e2f6c1f0e1f3a35f95ac71d13ca0e2d` |
| SHA-256 | `de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2` |
| SHA3-384 | `66daa9fa845695da1a71ea2b422ca0adef4bd1605230bb7440e1941369c3bcded4a4897eb3f357a227c9c935fea5bc3d` |
| TLSH | `T19AA3B51AAF601EF7E8AFCC3741B85B4A24CC655722A83BB57574D428B64B50F09E3CB4` |
| SSDEEP | `1536:NlgBAMqGzUnqs9tuaaNPJUB7oxSbZyAv2P7QSYFS8:NlgBAMhatuRMoMb2yn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_de27028a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2"
    family = "unknown"
    file_name = "de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2"
    file_type = "elf"
    first_seen = "2026-12-24 06:15:32"
  condition:
    hash.sha256(0, filesize) == "de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2"
}
```

### Sample 2: `69791f8bc56f12be`

| Field | Value |
|---|---|
| SHA-256 | `69791f8bc56f12beab3a4d1d32de6420b6f1fc7e4d6361316702c5a58744a0a8` |
| Family label | `unknown` |
| File name | `executor.exe` |
| File type | `exe` |
| First seen | `2026-12-24 06:15:21` |
| Reporter | `lukasch` |
| Tags | `exe, Executor, MediaFire, PasswordProtectedZip, Roblox, Stealer, Trojan` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db98bd9c9268726c453b964b684040f4` |
| SHA-1 | `5fa2eea8e2c437af7aa5d301a087aebe7a9c498d` |
| SHA-256 | `69791f8bc56f12beab3a4d1d32de6420b6f1fc7e4d6361316702c5a58744a0a8` |
| SHA3-384 | `9fa854770f362e2ede705b460cd75cc8e3a182ac43b1c4314aff82cf8d1d64840603f024af636fc8f91cad4a95d59616` |
| IMPHASH | `c92876938a24147249333e258957d0c4` |
| TLSH | `T11CE45F6592A7D489FE33C43CA49BD307736C2E928454E6B31295AF602B6937370DE70B` |
| SSDEEP | `12288:XexmFxRP5erlqUMwyM9tYso+Dasy5Zg3D6:7xR+tYso+Dasy5Z0D` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_69791f8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69791f8bc56f12beab3a4d1d32de6420b6f1fc7e4d6361316702c5a58744a0a8"
    family = "unknown"
    file_name = "executor.exe"
    file_type = "exe"
    first_seen = "2026-12-24 06:15:21"
  condition:
    hash.sha256(0, filesize) == "69791f8bc56f12beab3a4d1d32de6420b6f1fc7e4d6361316702c5a58744a0a8"
}
```

### Sample 3: `0ab5cd5818b4593a`

| Field | Value |
|---|---|
| SHA-256 | `0ab5cd5818b4593aa77f03d2dd87c11664ecd557be45556aaa9be9182fea11bc` |
| Family label | `unknown` |
| File name | `loader.sh` |
| File type | `sh` |
| First seen | `2026-12-24 05:52:35` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2569bec95418bc76204718593ddb537a` |
| SHA-1 | `4392bed00f57fa20ac4d8bf0494aed36c3878cf5` |
| SHA-256 | `0ab5cd5818b4593aa77f03d2dd87c11664ecd557be45556aaa9be9182fea11bc` |
| SHA3-384 | `b78404fe4c08711a5966de51ae226f48bcc9d5ae241c787093b37653bd72e810abdf5273c04e37c562de7f38f7f9d88f` |
| TLSH | `T19341AFE3F936EA307BDDC4796799AC9659C75E3B09207C00B4CE3C262F39169B154A38` |
| SSDEEP | `48:eNzJjewZ8ZFcSs28F2lehic34RBn0qw5JJZ70RNnRQKXQKqQZ9jm:8JjeoJ2S2l1Y4M/JZanRlDq69jm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_0ab5cd58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ab5cd5818b4593aa77f03d2dd87c11664ecd557be45556aaa9be9182fea11bc"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2026-12-24 05:52:35"
  condition:
    hash.sha256(0, filesize) == "0ab5cd5818b4593aa77f03d2dd87c11664ecd557be45556aaa9be9182fea11bc"
}
```

### Sample 4: `bb9d03e12a8f3a29`

| Field | Value |
|---|---|
| SHA-256 | `bb9d03e12a8f3a2908d897fbbc9a439e671325d338e06eb12b08458b4fefe0af` |
| Family label | `unknown` |
| File name | `macho_bb9d03e12a8f.bin` |
| File type | `macho` |
| First seen | `2026-12-24 05:30:20` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fdcd3bbfb6e2224ec1ff6ad7e31cb991` |
| SHA-1 | `54394a36ad943019673bf81b0251e4a966868f91` |
| SHA-256 | `bb9d03e12a8f3a2908d897fbbc9a439e671325d338e06eb12b08458b4fefe0af` |
| SHA3-384 | `cb9428b29498394c31a293e14543828cb1d9deb8ade90f878f71b266233c4e6f2fb334d882eb33b751e65787112fc6a5` |
| TLSH | `T166161230A222E9FAF78200B14D0C1F7574146AF15914BAF72727DB7A2935D83A9A37F1` |
| SSDEEP | `49152:2X+nr3K/CYry/OcSdtx2+ZrtyxjpEQ5PKuLxqkP8WVemNg/aKtEfecSRpx2mxpt4:a+r7LkWfP5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_bb9d03e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9d03e12a8f3a2908d897fbbc9a439e671325d338e06eb12b08458b4fefe0af"
    family = "unknown"
    file_name = "macho_bb9d03e12a8f.bin"
    file_type = "macho"
    first_seen = "2026-12-24 05:30:20"
  condition:
    hash.sha256(0, filesize) == "bb9d03e12a8f3a2908d897fbbc9a439e671325d338e06eb12b08458b4fefe0af"
}
```

### Sample 5: `74853f1281f51eeb`

| Field | Value |
|---|---|
| SHA-256 | `74853f1281f51eeb76652549b995d6e1075f73ed4e90ab02cf5582db1fdfa330` |
| Family label | `unknown` |
| File name | `macho_74853f1281f5.bin` |
| File type | `macho` |
| First seen | `2026-12-24 05:29:30` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e1b91e63aabebc59a02a5f3caf1e0c2` |
| SHA-1 | `347c83fdf39fc16c8cdb44df91fbd4a385f3ea06` |
| SHA-256 | `74853f1281f51eeb76652549b995d6e1075f73ed4e90ab02cf5582db1fdfa330` |
| SHA3-384 | `8397ce0fe8db2db7c8c0c08a79f5524b60f7c73b7b75c1e2932dd5de1beecfaa207d1c55e7af2127648be9bb3d4893e0` |
| TLSH | `T117162210526A1726D4C419718C180FC5346C27FDCEF9B7E7A7A1C7C66D39AE37AA2322` |
| SSDEEP | `49152:O5gADZraEIsY7VCf1M9pcAJEIanUUh/Y1pA1lvu6OwsLd8PxW7lgw:ObIanRh/q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_74853f12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74853f1281f51eeb76652549b995d6e1075f73ed4e90ab02cf5582db1fdfa330"
    family = "unknown"
    file_name = "macho_74853f1281f5.bin"
    file_type = "macho"
    first_seen = "2026-12-24 05:29:30"
  condition:
    hash.sha256(0, filesize) == "74853f1281f51eeb76652549b995d6e1075f73ed4e90ab02cf5582db1fdfa330"
}
```

### Sample 6: `41090d0f6fa04861`

| Field | Value |
|---|---|
| SHA-256 | `41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233` |
| Family label | `unknown` |
| File name | `41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233` |
| File type | `elf` |
| First seen | `2026-12-24 05:28:26` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3a8862779813fc002ba69d0e8fb0cc3` |
| SHA-1 | `fca5a4ea6cfafbd1f5d854bef2ba16c2b03e780e` |
| SHA-256 | `41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233` |
| SHA3-384 | `93cdaa82ef1e39c381e026441129a26013119420b75483530979e95fffaeff4bb84f9cd1aeb3cb3fcbb05a19bd11e547` |
| TLSH | `T1C4F020F85BC46E57D9F421BDD46D43712702C755D55BF757D01440180C03064AF5EA90` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glq3LpKUZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqbYUsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_41090d0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233"
    family = "unknown"
    file_name = "41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233"
    file_type = "elf"
    first_seen = "2026-12-24 05:28:26"
  condition:
    hash.sha256(0, filesize) == "41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233"
}
```

### Sample 7: `587ad528c6b73efc`

| Field | Value |
|---|---|
| SHA-256 | `587ad528c6b73efc085849a0890d72fbafdfc0e7b8bbe38283af075f587ae494` |
| Family label | `CoinMiner` |
| File name | `Bооtsехеc64.exe` |
| File type | `exe` |
| First seen | `2026-12-24 05:25:18` |
| Reporter | `AmadeyHunter` |
| Tags | `CoinMiner, exe, miner, Remus, RemusStealer, signed, stealer, XMRIG, XMRigMiner` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f1eae61797fa8c71ad80e4911649581` |
| SHA-1 | `d97102c1e3b5eca2110891c5d54aef7c33f9746d` |
| SHA-256 | `587ad528c6b73efc085849a0890d72fbafdfc0e7b8bbe38283af075f587ae494` |
| SHA3-384 | `6872d7dddae549e1387e7146d7343bbfcb536a3e502da2f8893e41474872532258b6a17fa48096e87ca91e57e9b8a58c` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T131E7230B6A841169E051DB398AA78361B670BC1DD73273EB6F80F2382F71BD26D75B50` |
| SSDEEP | `786432:kvkIbZSQ3bsG+NuW+YzeSID0JJf+34g7V:kvkIbZSu+NuWl/i0/+ImV` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_007_587ad528
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "587ad528c6b73efc085849a0890d72fbafdfc0e7b8bbe38283af075f587ae494"
    family = "CoinMiner"
    file_name = "Bооtsехеc64.exe"
    file_type = "exe"
    first_seen = "2026-12-24 05:25:18"
  condition:
    hash.sha256(0, filesize) == "587ad528c6b73efc085849a0890d72fbafdfc0e7b8bbe38283af075f587ae494"
}
```

### Sample 8: `130148fa870c2387`

| Field | Value |
|---|---|
| SHA-256 | `130148fa870c2387c9810714009622accd504167e46bacf2d6c6caa7ea89a994` |
| Family label | `Snowlight` |
| File name | `130148fa870c2387.bin` |
| File type | `elf` |
| First seen | `2026-12-24 05:24:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddf2e87113fe9152d718e1a0d20f2d82` |
| SHA-1 | `8983bd92051457a5c4e9fbf9e4eb5058f2b79355` |
| SHA-256 | `130148fa870c2387c9810714009622accd504167e46bacf2d6c6caa7ea89a994` |
| SHA3-384 | `d9cef84f79036a9d40893aa3c525a055fd51d479249b22c4ec480313c118047c79b8a62174bff8761ae15bc61a9c23ab` |
| TLSH | `T195123047A2D0CE3FC8D953384467122472B794BEDF629713064925B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6TH5ML09V1J9G8YmU+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH4ZMWT1YmVhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_008_130148fa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "130148fa870c2387c9810714009622accd504167e46bacf2d6c6caa7ea89a994"
    family = "Snowlight"
    file_name = "130148fa870c2387.bin"
    file_type = "elf"
    first_seen = "2026-12-24 05:24:08"
  condition:
    hash.sha256(0, filesize) == "130148fa870c2387c9810714009622accd504167e46bacf2d6c6caa7ea89a994"
}
```

### Sample 9: `28b64794b578ebdb`

| Field | Value |
|---|---|
| SHA-256 | `28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b` |
| Family label | `Mirai` |
| File name | `Owari.x86` |
| File type | `elf` |
| First seen | `2026-12-24 05:03:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1cc0fb18623108dba556462223657a51` |
| SHA-1 | `8e4c0e8a997d267ed883d6925aa9b00c71e2fd51` |
| SHA-256 | `28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b` |
| SHA3-384 | `7fbc12af93348b82bfae1bc184573ef7000d5b09c9edf9040483cd9b69298cf1b43ce5f5c3b37b66e898d836922db3b1` |
| TLSH | `T162633AC4A5C3ECB0DC115A79307FAB729A77E43E6428EA97E3985B32AB41702D10735D` |
| TELFHASH | `t18b1166f91abe08e9b7c05801d21a9e557d5a537f685037b30523983833bfd52607bc39` |
| SSDEEP | `1536:oz4ISKoCokp1RJIxn/RICPEkItXsdniBj+KuB5dF5hEJ:S/SKNokp1RJIxn/RICPEkItX9lunPzE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_28b64794
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b"
    family = "Mirai"
    file_name = "Owari.x86"
    file_type = "elf"
    first_seen = "2026-12-24 05:03:03"
  condition:
    hash.sha256(0, filesize) == "28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b"
}
```

### Sample 10: `400800c1b529890d`

| Field | Value |
|---|---|
| SHA-256 | `400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4` |
| Family label | `unknown` |
| File name | `400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4` |
| File type | `elf` |
| First seen | `2026-12-24 05:00:10` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c51363533776618823a811ed6aa7fb8` |
| SHA-1 | `95df9ea9a0796cce1096e254677ab83ca6148fa9` |
| SHA-256 | `400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4` |
| SHA3-384 | `2d8e92faf18bd438c2e42b4e8accf1facdd1f43cb6d9d448a6e56e320ade53f0f02536ec2c49c0c79379b29e7cda4dd7` |
| TLSH | `T18644E66B9CE550E8C0FED075C667B613BEB27058073827E72E609A601F56FF1A4B8B50` |
| TELFHASH | `t1fb812c7148ad3574b29bc91073a279f49a361de522ec34b05577a9d0eec6fc01ce2863` |
| SSDEEP | `6144:coeIdiwcC3NScBzGl9QRAZpY9gli5MrH2oAoKjZBC7eeYOXK:coeIA9+EuL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_400800c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4"
    family = "unknown"
    file_name = "400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4"
    file_type = "elf"
    first_seen = "2026-12-24 05:00:10"
  condition:
    hash.sha256(0, filesize) == "400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4"
}
```

### Sample 11: `4c739908cd1e06a9`

| Field | Value |
|---|---|
| SHA-256 | `4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257` |
| Family label | `unknown` |
| File name | `4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257.exe` |
| File type | `exe` |
| First seen | `2026-12-24 04:53:37` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b62533a85bf8068c74ca084d87e89462` |
| SHA-1 | `adf2e1e3ddb5346227e9a17d7881d481bc23c8a8` |
| SHA-256 | `4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257` |
| SHA3-384 | `e0261265b23b92ac67ed08436f35c8b9f18fe404227178c90a6fe9ef44d8faf565cda189c491c80be697c11d77b16d43` |
| IMPHASH | `4a40d255aab9fc8b24c5aea00fac15e4` |
| TLSH | `T10A868E07BF4515B5C08BC470C24B86275E2138CB1A36F56F8AD66A1A3F7A7F45F2EA04` |
| SSDEEP | `49152:6k/XueEweYpnYfu33L8eRmREKtXe+IpKzOkH9K6nZnkgEefPGlqvXePI8hpQGx/S:9/JHGhU3G93ZvPbfeXRU20aWEnrs` |
| ICON-DHASH | `c018cccc4cece400` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_4c739908
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257"
    family = "unknown"
    file_name = "4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257.exe"
    file_type = "exe"
    first_seen = "2026-12-24 04:53:37"
  condition:
    hash.sha256(0, filesize) == "4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257"
}
```

### Sample 12: `16a9810176ebfb10`

| Field | Value |
|---|---|
| SHA-256 | `16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a` |
| Family label | `SNOWLIGHT` |
| File name | `16a9810176ebfb10.bin` |
| File type | `macho` |
| First seen | `2026-12-24 04:25:21` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06262dfeb2cc3191c67fa2880545e2af` |
| SHA-1 | `defd7c1d2d1778e552706a4708a28f04a9f19a25` |
| SHA-256 | `16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a` |
| SHA3-384 | `3c0a3a2fa896347314e066f387a0956916c4c0e64ab992b887f5be71340e1e670831c53eb8635109243caefc88b0f6a7` |
| TLSH | `T166E22D43AB4C8965C26D42301AF71BC6A616F5B09EE26B875750C7217EE17883C72E8F` |
| SSDEEP | `96:x94ZZh5vvURVZqDDt0TOTLZ0BbFw2hHKk6XrMclSibFqAMcl:z4ZZXvv4VZMt0TO2bVl/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_012_16a98101
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a"
    family = "SNOWLIGHT"
    file_name = "16a9810176ebfb10.bin"
    file_type = "macho"
    first_seen = "2026-12-24 04:25:21"
  condition:
    hash.sha256(0, filesize) == "16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a"
}
```

### Sample 13: `418923f0bf544e89`

| Field | Value |
|---|---|
| SHA-256 | `418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179` |
| Family label | `SNOWLIGHT` |
| File name | `418923f0bf544e89.bin` |
| File type | `macho` |
| First seen | `2026-12-24 04:25:12` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `127efc365149c6ee5360dd23608533d7` |
| SHA-1 | `a2a05613e1ae0028c452b768fb10b30f6920ed16` |
| SHA-256 | `418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179` |
| SHA3-384 | `2d0ca433697752a010ec2ba2ec0fa55ab3fe794c82eefbf4cf6bca1b1086e4d14bc8ba884824c1e6f03991d4ec0b59cd` |
| TLSH | `T13EE22D43AB4C8965C26D82301AF71BC6A615F5B09EE16B875750C7217EE17883C72E8F` |
| SSDEEP | `96:x94ZZh5vvUWVZqDDt0TOTLZ0BbFw2VHKk6XrMclSibFqAMcl:z4ZZXvvHVZMt0TO2bVR/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_013_418923f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179"
    family = "SNOWLIGHT"
    file_name = "418923f0bf544e89.bin"
    file_type = "macho"
    first_seen = "2026-12-24 04:25:12"
  condition:
    hash.sha256(0, filesize) == "418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179"
}
```

### Sample 14: `1e492b2eb5f0aab9`

| Field | Value |
|---|---|
| SHA-256 | `1e492b2eb5f0aab96c02f6acecd91804a39b7ad47ac7b57ca981f28c7961b5ba` |
| Family label | `SNOWLIGHT` |
| File name | `1e492b2eb5f0aab9.bin` |
| File type | `macho` |
| First seen | `2026-12-24 04:25:04` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47b2c496d9fdb0ea29139458abeb6131` |
| SHA-1 | `127b04bba5ac5ed5d54ce45d028ee94f2c01843d` |
| SHA-256 | `1e492b2eb5f0aab96c02f6acecd91804a39b7ad47ac7b57ca981f28c7961b5ba` |
| SHA3-384 | `3f658fc03b838824988e9c233b318a84811695ffb0110e3d3a4b21eff9b9d3258a5a17c9317ae4407cf77c68347f17d7` |
| TLSH | `T127E22D43AF4C8965C26D42301AF71BC6A615F5B09EE16B8B5750C7217EE17883C72E8F` |
| SSDEEP | `192:z4ZZXvv3VZMt0TO2bVRC/6bMclRbJMcl:z4P33y+lRb/l` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_014_1e492b2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e492b2eb5f0aab96c02f6acecd91804a39b7ad47ac7b57ca981f28c7961b5ba"
    family = "SNOWLIGHT"
    file_name = "1e492b2eb5f0aab9.bin"
    file_type = "macho"
    first_seen = "2026-12-24 04:25:04"
  condition:
    hash.sha256(0, filesize) == "1e492b2eb5f0aab96c02f6acecd91804a39b7ad47ac7b57ca981f28c7961b5ba"
}
```

### Sample 15: `dcfd9ba406922b9e`

| Field | Value |
|---|---|
| SHA-256 | `dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307` |
| Family label | `Mirai` |
| File name | `kworkerd-writeback` |
| File type | `elf` |
| First seen | `2026-12-24 04:22:37` |
| Reporter | `boredchilada2` |
| Tags | `elf, iot, kworkerd, Mirai, ppc, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `290dfc4c2b9205254686c832bff62612` |
| SHA-1 | `96d953150fb66be169ec9358ed31b28baf736306` |
| SHA-256 | `dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307` |
| SHA3-384 | `cbbe480d0e3844e662d0c6d8c95abf07997322460c5a394e431bbebffea3c3e2cd6254432b25368ded3646acf30d93b8` |
| TLSH | `T132944B03F7090A43E2532DF0253B6BE193EEADD128B4F2416C4EBA8642F3D719556ADD` |
| SSDEEP | `6144:NcVyBztGVltRO8mEkGXUO/c0/l28Ucmxfh4VWnhjygRZGMHt/wNYG:NfBIl68ULhkKjn5G` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_dcfd9ba4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307"
    family = "Mirai"
    file_name = "kworkerd-writeback"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:37"
  condition:
    hash.sha256(0, filesize) == "dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307"
}
```

### Sample 16: `9fe9bbfd8602f417`

| Field | Value |
|---|---|
| SHA-256 | `9fe9bbfd8602f417d56ff37f00238340e9597d814db040e2478f304d5bd1db12` |
| Family label | `unknown` |
| File name | `kworkerd-cgroup` |
| File type | `elf` |
| First seen | `2026-12-24 04:22:26` |
| Reporter | `boredchilada2` |
| Tags | `elf, iot, kworkerd, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95caf1b9d3c898ea0a6a46bc6e44bf68` |
| SHA-1 | `ec912952978449feb4f0c2df00800030fe1519df` |
| SHA-256 | `9fe9bbfd8602f417d56ff37f00238340e9597d814db040e2478f304d5bd1db12` |
| SHA3-384 | `1896af82c68813bac1b59282073dd795a90aee6b96457002ca871bb600b3a6209a9a5bb6992ff7e9121d6d77fd53b7b1` |
| TLSH | `T10FD312C090986B1DDDC2E77C3185066BE3325FFB5412A6B0D3810E5D5ADCA9E2B62B72` |
| TELFHASH | `t1adb002c39f9718c7118a50944d5105180f9417e46dc471950e6b33053e13b938531c24` |
| SSDEEP | `3072:mWmoW4z+SON9sd3dSb7MafnQV5q4EnBBLsYvyBiaDbnxQyRC2POaLa53D:8oU3N9sddeQV58BBQeyx/xH82Fo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_9fe9bbfd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fe9bbfd8602f417d56ff37f00238340e9597d814db040e2478f304d5bd1db12"
    family = "unknown"
    file_name = "kworkerd-cgroup"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:26"
  condition:
    hash.sha256(0, filesize) == "9fe9bbfd8602f417d56ff37f00238340e9597d814db040e2478f304d5bd1db12"
}
```

### Sample 17: `483a425304695f8a`

| Field | Value |
|---|---|
| SHA-256 | `483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec` |
| Family label | `Mirai` |
| File name | `kworkerd-irq` |
| File type | `elf` |
| First seen | `2026-12-24 04:22:16` |
| Reporter | `boredchilada2` |
| Tags | `arm, elf, iot, kworkerd, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `86b46c00b7295492e83bc00e73de35d7` |
| SHA-1 | `6539438c443a48ca0ea198b44a364537989afe88` |
| SHA-256 | `483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec` |
| SHA3-384 | `804b44318f474af61d87300b10552e5570e4d066f7abac72e860189c4a492c4f9b7fa0783d57f9705e490422611497d3` |
| TLSH | `T1F294181ABE419F16C6D597B6FBAE429C331267A8D6EF3003C9146F65338A49F0E37241` |
| TELFHASH | `t1efd02236826e18ea72c8dcc1865af10529a0e00ebee8e1c02ec21c84ce83cf290a0b10` |
| SSDEEP | `6144:bEovZyqNmiSv2wzpIC67yDOzEsD88B25Fs44RH8o2RXDAX5ZGMHrKzACz:4ovXNmiOzH67eG82Ms4qHNBXlKX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_483a4253
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec"
    family = "Mirai"
    file_name = "kworkerd-irq"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:16"
  condition:
    hash.sha256(0, filesize) == "483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec"
}
```

### Sample 18: `eaafefb5755a9cf6`

| Field | Value |
|---|---|
| SHA-256 | `eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560` |
| Family label | `Gafgyt` |
| File name | `kworkerd` |
| File type | `elf` |
| First seen | `2026-12-24 04:22:05` |
| Reporter | `boredchilada2` |
| Tags | `elf, Gafgyt, iot, kworkerd, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a51997374a188e87511f1efca0d68808` |
| SHA-1 | `e3f2456b1cb8e768b80a04cada19054b10d6ceb2` |
| SHA-256 | `eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560` |
| SHA3-384 | `db2cce922b389963c15b7b5f4f618d2aaa8b15f16855f4309e59a0d242b6fff182e85f1c16e2c08dc2aa27daac368057` |
| TLSH | `T107E312194CA9A140E7A61370BD7783E6AECFFE11B3B8750640C086AD2B16FDF15121E6` |
| SSDEEP | `3072:cstpcKazYgPmPGtNn2RJhJtdvT9MC4BreHy2QxtiAp:N5qP+OtNnWJ7tdvTSdBCFjAp` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_018_eaafefb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560"
    family = "Gafgyt"
    file_name = "kworkerd"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:05"
  condition:
    hash.sha256(0, filesize) == "eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560"
}
```

### Sample 19: `9dd250dbb73c5b38`

| Field | Value |
|---|---|
| SHA-256 | `9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb` |
| Family label | `Mirai` |
| File name | `f5_update_bcn` |
| File type | `elf` |
| First seen | `2026-12-24 04:21:46` |
| Reporter | `boredchilada2` |
| Tags | `elf, go, implant, Mirai, Sliver` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a0109095a53cf5942db1c3d3bf2bf9bf` |
| SHA-1 | `b30fad355cee9b8082985bde790fbe978619f252` |
| SHA-256 | `9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb` |
| SHA3-384 | `56082800ccb70e27ed9d47e72ab12a5d4088c80b77b0a20ccc00c1d5adb58ceb6226ccf50b0613fbfabbff40347d49ac` |
| TLSH | `T1CAF63847F9A619A4C0BDC130C5B6A2177B717C4A4B3063D70F50B6682F73BE4AAB9784` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:nQgPpXFPOFQ3oEHKyybFIFRNHINHoTPrBBBJ5bGdlYDaDwBmAlVl+uJCZFE3:HhITEByLcjBudlYDa0mAlWxZ23` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_9dd250db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb"
    family = "Mirai"
    file_name = "f5_update_bcn"
    file_type = "elf"
    first_seen = "2026-12-24 04:21:46"
  condition:
    hash.sha256(0, filesize) == "9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb"
}
```

### Sample 20: `1124fd548bb00538`

| Field | Value |
|---|---|
| SHA-256 | `1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943` |
| Family label | `unknown` |
| File name | `VMware.exe` |
| File type | `exe` |
| First seen | `2026-12-24 04:21:34` |
| Reporter | `boredchilada2` |
| Tags | `exe, hagent, hcons, socks` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `178c9d3bdf63878f4408f5a648e4126d` |
| SHA-1 | `a11368effc04a60096dce1b9e2653771a3c3084f` |
| SHA-256 | `1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943` |
| SHA3-384 | `cb804297ce2a879cef342e8d26f8eac97c1ac374f109494ade5bccaf38f28b88f105a38df1b1a11ab93d8c1db18e7a14` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T1FE562317F7028DD2C2C4C17490BD82B99F722879D7C687FA12189726FEA5278CFE1991` |
| SSDEEP | `98304:t8TgcZK3GYmbGiJZPFm5n2ORJRLpTeMKgxfBKs1ax5NK+ZX8tajm4afUKxxHfEZ:mh0DmzJZN3ORJ0gxf91aTFGs3HKjcZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_1124fd54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943"
    family = "unknown"
    file_name = "VMware.exe"
    file_type = "exe"
    first_seen = "2026-12-24 04:21:34"
  condition:
    hash.sha256(0, filesize) == "1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943"
}
```

### Sample 21: `e76146a81e1df5f7`

| Field | Value |
|---|---|
| SHA-256 | `e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664` |
| Family label | `unknown` |
| File name | `honeypot-sample-e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664` |
| File type | `sh` |
| First seen | `2026-12-24 04:04:00` |
| Reporter | `loryy` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `910a46fecbc9a9d27b96e49736c5bc0f` |
| SHA-1 | `08bb933170ca4a0297fdf7cef4d6f9bfd780f952` |
| SHA-256 | `e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664` |
| SHA3-384 | `7c5ed76a21da767a1ce82105aa0a472d06f1f67849a3e19357391121aa674849d0ec8113ca17442de08e0877852c3865` |
| TLSH | `T13471D3C0B4A42F307CB698572369280836C1A5D76AE14FE6F9C8F6B1488FD6575803EF` |
| SSDEEP | `96:17e7x7Qto3kgwq9YHzyB7z7y7BQfOOBAvO1ylcVwPp07oX2QfO9YHFA/IwIXlgfs:BMNJ3A57` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_e76146a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664"
    family = "unknown"
    file_name = "honeypot-sample-e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664"
    file_type = "sh"
    first_seen = "2026-12-24 04:04:00"
  condition:
    hash.sha256(0, filesize) == "e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664"
}
```

### Sample 22: `1290685ba93fe026`

| Field | Value |
|---|---|
| SHA-256 | `1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed` |
| Family label | `Mirai` |
| File name | `honeypot-sample-1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed` |
| File type | `elf` |
| First seen | `2026-12-24 03:48:09` |
| Reporter | `loryy` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a718e86a437704fc791e75edfb8ec0b0` |
| SHA-1 | `9918408d9b7f9838836ff7cca92c849111b89e84` |
| SHA-256 | `1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed` |
| SHA3-384 | `efce547076a4be5be0af2fa7d669df13e66d6ad5f56b83bdfa2cfbac82eac20150249a6cad4e7bd5e46f12b081690702` |
| TLSH | `T114746523D9164895E4248CF222673785AC4B83BF8CE721E3ED5A49A1FF3145F51BAEC1` |
| SSDEEP | `3072:70lp1NeonT2ahxtQbwgF1MiyshBTsggh+joChq:725TMbMQhBZjoyq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_022_1290685b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed"
    family = "Mirai"
    file_name = "honeypot-sample-1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed"
    file_type = "elf"
    first_seen = "2026-12-24 03:48:09"
  condition:
    hash.sha256(0, filesize) == "1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed"
}
```

### Sample 23: `d5af5f53d1cb721b`

| Field | Value |
|---|---|
| SHA-256 | `d5af5f53d1cb721bda1fbfe72a8961f4430e83b9cbe83ea1dc8f997325d730b9` |
| Family label | `unknown` |
| File name | `bot_mips` |
| File type | `elf` |
| First seen | `2026-12-24 03:47:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `564c7529f45f86adaa2fb4f2d112dfcc` |
| SHA-1 | `012081c77351580951692c2069751407cce2195b` |
| SHA-256 | `d5af5f53d1cb721bda1fbfe72a8961f4430e83b9cbe83ea1dc8f997325d730b9` |
| SHA3-384 | `b098e9bc667e2fad6f79b7e45f25c6678745f28006c9f22f76263ca067da6dd3662774a1768561cc781015feb5017df0` |
| TLSH | `T1D863E727AF944DA7C8D5CE31447B8358917F8C39C7D6B327921D81CD1A8778C0EABA88` |
| TELFHASH | `t125c08c0935ba804f12e308308cda0b402083a8139aa19c368b08efda8537915e201d0f` |
| SSDEEP | `1536:z8sssJKBOO0ANL7NRepULFXLpNQsPdIuSDRefjYu9RBuqmJj+NP+KfnEnONaynMm:AdsJKBOO0ANL7NRepULFXLpNQsPdIuSw` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_d5af5f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5af5f53d1cb721bda1fbfe72a8961f4430e83b9cbe83ea1dc8f997325d730b9"
    family = "unknown"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-24 03:47:07"
  condition:
    hash.sha256(0, filesize) == "d5af5f53d1cb721bda1fbfe72a8961f4430e83b9cbe83ea1dc8f997325d730b9"
}
```

### Sample 24: `91c49371471a0f74`

| Field | Value |
|---|---|
| SHA-256 | `91c49371471a0f74f6d06b19b7c54fc8e0be03c46ac19a196287232655a6a98d` |
| Family label | `unknown` |
| File name | `bot_linux_armv7` |
| File type | `elf` |
| First seen | `2026-12-24 03:47:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d1e122324d1b456eb9ce81640ddf5dc` |
| SHA-1 | `6ece802122764eb0d5c8a1cfa7961d03bafb5c39` |
| SHA-256 | `91c49371471a0f74f6d06b19b7c54fc8e0be03c46ac19a196287232655a6a98d` |
| SHA3-384 | `59fde78f8ce91a9d076d68d6239c85f0e69158636710fcd7e518dd27bcc14c13829176f5b1bf217b657f121b25742e6d` |
| TLSH | `T11082079393CA8D33CDC646361B270E116B76E4F89F069B17691EA4802DC6F4CAF64F90` |
| TELFHASH | `t19bc08c1935ba804f12e308308cda0b402097a8139aa1ac369b08efeaa137915e201d0f` |
| SSDEEP | `384:GBNnbnDK2SFIhOj61yuK/8xHHIRL6bnS4R:6jDK2sIhOe1+/8VHY4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_91c49371
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91c49371471a0f74f6d06b19b7c54fc8e0be03c46ac19a196287232655a6a98d"
    family = "unknown"
    file_name = "bot_linux_armv7"
    file_type = "elf"
    first_seen = "2026-12-24 03:47:04"
  condition:
    hash.sha256(0, filesize) == "91c49371471a0f74f6d06b19b7c54fc8e0be03c46ac19a196287232655a6a98d"
}
```

### Sample 25: `ce3fff897f8caebe`

| Field | Value |
|---|---|
| SHA-256 | `ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0` |
| Family label | `Mirai` |
| File name | `honeypot-sample-ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0` |
| File type | `sh` |
| First seen | `2026-12-24 03:44:38` |
| Reporter | `loryy` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `65b39bfc52791a06481dece2f5c4215a` |
| SHA-1 | `9b2ce92b1396392239457853ddf1007aadd90829` |
| SHA-256 | `ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0` |
| SHA3-384 | `cc9b6f7d41fe6310762aed85cdecd84961be2956b7314abb2903d8982f356d31ec767149ad27e075901a22df79ff3dca` |
| TLSH | `T18E81D0C4C1444F346C52AE16FABA422C6292F2E794EBEFC2DFC4A9F1014EE58794175A` |
| SSDEEP | `96:is737x7jsaoIsgCgwxsKYYsIyGs7I7y7GsBfNsHBTsUOisbl3sCwQsm0ks5XlsBy:BLNJ+Ay` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_ce3fff89
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0"
    family = "Mirai"
    file_name = "honeypot-sample-ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0"
    file_type = "sh"
    first_seen = "2026-12-24 03:44:38"
  condition:
    hash.sha256(0, filesize) == "ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0"
}
```

### Sample 26: `b2bcd3c8c9c70447`

| Field | Value |
|---|---|
| SHA-256 | `b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a` |
| Family label | `Mirai` |
| File name | `b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a` |
| File type | `elf` |
| First seen | `2026-12-24 03:21:41` |
| Reporter | `BlackdomeIntel` |
| Tags | `blackdome, elf, honeypot, Mirai, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `26514792bb02b4c852bb1f38e5b62a3c` |
| SHA-1 | `bb635a5dd237a3da610e99f7f16309df8825e06b` |
| SHA-256 | `b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a` |
| SHA3-384 | `2042cdbf7a5da9f0bf4f99942e7b335311e530e56186eb11e9b48b967a8c1b2afa7bce35a830ef73443d98c24609afc4` |
| TLSH | `T16E859E97F2A3B0BCD057C4344BDBCAA26525B4341A217E7B77C0CB322D76D942769B22` |
| TELFHASH | `t1ac21fd0c8fc24adb65fb4c2c568687c1f14c5c16e90734a2db9d99195fa7cd015c7cd8` |
| SSDEEP | `24576:/MdZQxv2CDSk/Tl8ADfg6kRQdf9ToYNW+FTMM/a3WKOZVncjJm5lNQcYOpbBI9mt:lbY6E+1ToYNWUXUWKOZVncjJm3jYkBd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_b2bcd3c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a"
    family = "Mirai"
    file_name = "b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a"
    file_type = "elf"
    first_seen = "2026-12-24 03:21:41"
  condition:
    hash.sha256(0, filesize) == "b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a"
}
```

### Sample 27: `62fdfa0b71ef9d5c`

| Field | Value |
|---|---|
| SHA-256 | `62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38` |
| Family label | `Mirai` |
| File name | `62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38` |
| File type | `elf` |
| First seen | `2026-12-24 03:02:19` |
| Reporter | `anonymous` |
| Tags | `ARM, cowrie, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e214baab81ff87aed4514dacafb9f3e0` |
| SHA-1 | `8c1125d43e516ebd0e0e4bffd1f308caf7252957` |
| SHA-256 | `62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38` |
| SHA3-384 | `355bc8733195a78d5057e93ee76e3250c12f13ef4e751dc306be9e844ad78fa80497cce3be1c31bac1b54eb263bd338e` |
| TLSH | `T14541AE9AA3D37D2BCC540233DCAF5310E362AE94C65FF553E71216290C2F61A1F2215A` |
| TELFHASH | `t19f900224424f44549a804241e0dd66018ed0e3131125289007d0444014033206005141` |
| SSDEEP | `48:JYolMOFqDPtRrkFSy4WzLmGIfNy36tRrkFSy4WzLmGIRNyz:JYolMOFwrkFMWzSK36rkFMWzS4z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_62fdfa0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38"
    family = "Mirai"
    file_name = "62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38"
    file_type = "elf"
    first_seen = "2026-12-24 03:02:19"
  condition:
    hash.sha256(0, filesize) == "62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38"
}
```

### Sample 28: `85c762062aef5afd`

| Field | Value |
|---|---|
| SHA-256 | `85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22` |
| Family label | `Mirai` |
| File name | `85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22.elf` |
| File type | `elf` |
| First seen | `2026-12-24 02:58:21` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1526e1a4f1071cb565527e44a8fb026` |
| SHA-1 | `7720d9d011ff8bb3687f1ab1ce9fe9500782b940` |
| SHA-256 | `85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22` |
| SHA3-384 | `95284e9e0a4ddf2310a9eacbcf5fce15711231023813ac3d9707984bd07a5cccc8b6474fdbe3eb7b4af5f1fecb9ec682` |
| TLSH | `T1ECF13356BAEBCD73CCAD233A07678714337588D2AB42AB13611C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtWWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7C4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_85c76206
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22"
    family = "Mirai"
    file_name = "85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:58:21"
  condition:
    hash.sha256(0, filesize) == "85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22"
}
```

### Sample 29: `4434e36687095a6c`

| Field | Value |
|---|---|
| SHA-256 | `4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57` |
| Family label | `unknown` |
| File name | `4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57.elf` |
| File type | `elf` |
| First seen | `2026-12-24 02:56:49` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fbe45bed61ac9a1e52ea4485596899a9` |
| SHA-1 | `12ede9f948238c9afab61ff00d280d44f24caae4` |
| SHA-256 | `4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57` |
| SHA3-384 | `61b53619a3b60c006ddab0f5665ef9de7317eaeb4059d816db88ed7b97115b9a96488a5dadb6e3967749b9240e103c2a` |
| TLSH | `T11B22ED17F3D5DDFFC8AA577409A712703223C836DB428783680C46547FAB29E6EA5684` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOttsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxttsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_4434e366
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57"
    family = "unknown"
    file_name = "4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:56:49"
  condition:
    hash.sha256(0, filesize) == "4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57"
}
```

### Sample 30: `29d0c7ca0f2853ba`

| Field | Value |
|---|---|
| SHA-256 | `29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623` |
| Family label | `unknown` |
| File name | `29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623.elf` |
| File type | `elf` |
| First seen | `2026-12-24 02:56:42` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ced2cc8fafdd277a01f7bb1458bc2f52` |
| SHA-1 | `b001c6f26a9be0b2f8ce04240e18e1b68ac9de4a` |
| SHA-256 | `29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623` |
| SHA3-384 | `4e36bec67a6a386fc4e208cb1f199af19e38c3127426dbd41dcb8e7b23c3bd1cb3f721c023457d5b9e705d754559f50b` |
| TLSH | `T1C5E12382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AACAD76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsBLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvsg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_29d0c7ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623"
    family = "unknown"
    file_name = "29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:56:42"
  condition:
    hash.sha256(0, filesize) == "29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623"
}
```

### Sample 31: `44352218ef38038b`

| Field | Value |
|---|---|
| SHA-256 | `44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e` |
| Family label | `Snowlight` |
| File name | `44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e.elf` |
| File type | `elf` |
| First seen | `2026-12-24 02:56:37` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5eab3f74cc88d771c8c16e9fe1541a37` |
| SHA-1 | `a6652cbdc461f599b50fc9412983706da7388d4d` |
| SHA-256 | `44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e` |
| SHA3-384 | `3558b41f7783759dc02b25e18b6d2ee14e85967187313f4700d7fd669aff79240d8ad9fd651e8717ea3bc4d81c7adee4` |
| TLSH | `T102E15307E2D5CD72D8CD133846935749213AC86EAB839F03650C59A9EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccF9146Ewz7cSym4S2ofahbpZiQ:fsue7c8J/Fym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_031_44352218
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e"
    family = "Snowlight"
    file_name = "44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:56:37"
  condition:
    hash.sha256(0, filesize) == "44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e"
}
```

### Sample 32: `219c34aa95c7e385`

| Field | Value |
|---|---|
| SHA-256 | `219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7` |
| Family label | `SNOWLIGHT` |
| File name | `219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7.bin` |
| File type | `macho` |
| First seen | `2026-12-24 02:54:22` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2e86efaf9621cb1c338d441becb9eef1` |
| SHA-1 | `795dea51f2a04dcfb38b27a1b68b8c251c14646a` |
| SHA-256 | `219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7` |
| SHA3-384 | `3dcc1a9eea51fc392e44e0fe646fdb0882402dabfe777d9ba44b59086d7897fa42c6e470ab258ebaee3ac6684df52420` |
| TLSH | `T152E23E43675C5929D45D83B922FB1B676609F8A009D45B432F50DA282FE23847CB0EDB` |
| SSDEEP | `96:xcIZEN+5DbDP67li97WsCtwYjqclS06W1YbqclSl:GI2N+5DbDyjwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_032_219c34aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7"
    family = "SNOWLIGHT"
    file_name = "219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7.bin"
    file_type = "macho"
    first_seen = "2026-12-24 02:54:22"
  condition:
    hash.sha256(0, filesize) == "219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7"
}
```

### Sample 33: `1671bf7be8bd4a4b`

| Field | Value |
|---|---|
| SHA-256 | `1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a` |
| Family label | `unknown` |
| File name | `1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:53:29` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b0645d905298b52bc717957518c9176` |
| SHA-1 | `52b46ab035ee2b2aa4f20034a282c6557c2c2011` |
| SHA-256 | `1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a` |
| SHA3-384 | `905a5a7bcaa60706e49883d4b9be3004e1ff475d0231af1d08df73a9bc102abc45020d192641e61e90335b920afed300` |
| IMPHASH | `4bac0c3ea46ef8aaa13f3ce44b120a62` |
| TLSH | `T1F4E328D47A991CD6FA14523C95D2D2322B3DF5E1CA974B436930BA320E52FC23DD622E` |
| SSDEEP | `3072:+RnAB+l5J70LmHmH7Q10pw5z110t7ynMHC:krqmGs10jHC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_1671bf7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a"
    family = "unknown"
    file_name = "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:53:29"
  condition:
    hash.sha256(0, filesize) == "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a"
}
```

### Sample 34: `64937b14617f8742`

| Field | Value |
|---|---|
| SHA-256 | `64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c` |
| Family label | `unknown` |
| File name | `64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:53:24` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13bbdd182e0f1ead8b57d11928e71471` |
| SHA-1 | `56214dc698884464fe1f90184b196e9b6a9d61ac` |
| SHA-256 | `64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c` |
| SHA3-384 | `61b8712dc69365243f402d95953caaab3466a67384ca20b7a99dd0c91687e5d0805bce2a0d244bbf07f842d2f28b1c55` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T14F764A03ECA555E9C1ADE23585639152BB717C484B3223D73BA0F3286F76BE06EB9350` |
| SSDEEP | `49152:ahB6b3sj6bY8o1seLLoNuYL7LwzHo+1PVU473HMyCfQk3EnmWO5FmvB9VVUBGvNZ:arnfRLOuHzl73MfUUFpeuykvOS8tE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_64937b14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c"
    family = "unknown"
    file_name = "64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:53:24"
  condition:
    hash.sha256(0, filesize) == "64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c"
}
```

### Sample 35: `b6055ab1962a6ab9`

| Field | Value |
|---|---|
| SHA-256 | `b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1` |
| Family label | `unknown` |
| File name | `b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:53:18` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1151546f170d58bb0be8d7db20cdc650` |
| SHA-1 | `7993c6f46c37548d5a1967325f2222cea1232f0e` |
| SHA-256 | `b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1` |
| SHA3-384 | `1e0a731c59a86218ad948abbdb0366b2ea2de1a0f7389aa15c80f96aef0c84d72232c8da35b4a08dc5462c25247e649c` |
| IMPHASH | `4bac0c3ea46ef8aaa13f3ce44b120a62` |
| TLSH | `T1ADE329E47AD85CC7EA14563C96E2D2312B3CB5E1C6574B136930BA320E62FD23DD612E` |
| SSDEEP | `3072:e4Kcap+rM0F3yjvtPEwbkF/3OL8S1VXY7yTjC:Gc4+rtU1scYfuzjC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_b6055ab1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1"
    family = "unknown"
    file_name = "b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:53:18"
  condition:
    hash.sha256(0, filesize) == "b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1"
}
```

### Sample 36: `d6c99209df165e94`

| Field | Value |
|---|---|
| SHA-256 | `d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba` |
| Family label | `unknown` |
| File name | `d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:51:43` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a99ee9733bbbb5410c5e8d2259342b02` |
| SHA-1 | `fae87dae8edded31a32d04fa8a354b12e4506e50` |
| SHA-256 | `d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba` |
| SHA3-384 | `ab9ca45a4b8e3bd1fc60df125692c1901c2d4f5735ebdafe518acba78aeed05e9ad93c86b56b909549744c1915b18456` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T150663813EDA515E8C1AE923189B29153BB317C894B2127D72B90F7382F77BD0ADB9350` |
| SSDEEP | `49152:cOhihfvOC3btsmjTvujGUtgCEpvrpBGDF60fVP4d4h5yWKFpYGT8puzKQK1K6WL2:cOqH1CQ06ubDfLGR/E2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_d6c99209
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba"
    family = "unknown"
    file_name = "d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:51:43"
  condition:
    hash.sha256(0, filesize) == "d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba"
}
```

### Sample 37: `d7367a4555057cb9`

| Field | Value |
|---|---|
| SHA-256 | `d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a` |
| Family label | `unknown` |
| File name | `d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:51:37` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff3b149b81b89ac3657f0c88748d990d` |
| SHA-1 | `57a18c65c53a5aa41d0a469ea066437c0965d024` |
| SHA-256 | `d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a` |
| SHA3-384 | `16fb99c02b8c73c0e0e450245859f3bc703ec58fafb8895815c4adaa37aa36af3666d47f139f69564009232b9c20fbc1` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1B7764A03ECA555E9C1ADE23585639152BB717C484B3223D73BA0F3286F76BE06EB9350` |
| SSDEEP | `49152:ahB6b3sj6bY8o1seLLoNuYL7LwzHo+1PVU473HMyCfQk3EnmWO5FmvB9VVUBGvNf:arnfRLOuHzl73MfUUFpeuykvOS8tEs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_d7367a45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a"
    family = "unknown"
    file_name = "d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:51:37"
  condition:
    hash.sha256(0, filesize) == "d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a"
}
```

### Sample 38: `2e495cd2fc62d3c3`

| Field | Value |
|---|---|
| SHA-256 | `2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4` |
| Family label | `Snowlight` |
| File name | `2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4.elf` |
| File type | `elf` |
| First seen | `2026-12-24 02:49:15` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `45f80e25ea47d8a4d850801f2029ff17` |
| SHA-1 | `0df2cc117c3b1b649cdd8dabfc3578c4fa13c994` |
| SHA-256 | `2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4` |
| SHA3-384 | `b120e11b1b1ecf0710761c4d6e3ddb583d1538dd55b8b875077305d5bdbee8ab83939f6c65026807462cae3ef8f3dd95` |
| TLSH | `T1CC125147A2D1CE7FC8E813384457122472BBD47ADFA29713050C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5jlTTej6TNJ9VwNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTjTTfTpVwdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_038_2e495cd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4"
    family = "Snowlight"
    file_name = "2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:49:15"
  condition:
    hash.sha256(0, filesize) == "2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4"
}
```

### Sample 39: `3d886b9e19e9d190`

| Field | Value |
|---|---|
| SHA-256 | `3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee` |
| Family label | `unknown` |
| File name | `3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:48:27` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71d9fa57d9b3ad530f6fac8fbbdb697a` |
| SHA-1 | `e4676f3d57f71292eb592d8dd1160a192135c2dd` |
| SHA-256 | `3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee` |
| SHA3-384 | `7342d24a280555f444e87afc93314b4608afb036c19bf98970b20cc0441030d1d078d3b5ec70a36ebd8f01c9790fbd83` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1DAD533BB4B365E43EAB3C9B2057849658E58072F6E51D74F4A047188FEEE3B10F1AB14` |
| SSDEEP | `49152:95RZku6cc49Ff4qdrt+fVSv/MSToNTXl8u+MCGSnk2rxAJJLbeaT3N5TInjn:92Sc0vtQIEiox1yPlEJ/eK3NV` |
| ICON-DHASH | `cce8a8b0f0c8c8c4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_3d886b9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee"
    family = "unknown"
    file_name = "3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:48:27"
  condition:
    hash.sha256(0, filesize) == "3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee"
}
```

### Sample 40: `1a20364b8e116cbe`

| Field | Value |
|---|---|
| SHA-256 | `1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae` |
| Family label | `OverlordRAT` |
| File name | `1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:48:19` |
| Reporter | `Tuxxin` |
| Tags | `exe, OverlordRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9021c324c66ebd359275a2d6a74113d7` |
| SHA-1 | `ed36271b3ee8c21de1e3f247a417321f026c1e35` |
| SHA-256 | `1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae` |
| SHA3-384 | `b2f630adcc3ba097bbb7e1a4b736e75c0d87296aed3e447348448e3ade8dafb188c8debcc77f70dc9b02e4e7eb1716bd` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T1A4A63B57ED6555E9C0AED17189629123BB723C490B3123D72F50F7282F36BE0AEBA314` |
| SSDEEP | `49152:9TCkbITOktuZsZltwzg6adMP97bYX9tMVN1nwkXv6p6TCE8OU0l+pXPPCchfMeX1:9T9E6K4bfWacvPCcvDYy2x1GKE` |

#### Technical Assessment

- The sample is tracked as `OverlordRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_OverlordRAT_040_1a20364b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae"
    family = "OverlordRAT"
    file_name = "1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:48:19"
  condition:
    hash.sha256(0, filesize) == "1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae"
}
```

### Sample 41: `4f79369b4202b277`

| Field | Value |
|---|---|
| SHA-256 | `4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a` |
| Family label | `unknown` |
| File name | `4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:48:13` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42350b5230fa46326175395036893f40` |
| SHA-1 | `d123c7047b4eb4d8627f06df206e3e87bf296b08` |
| SHA-256 | `4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a` |
| SHA3-384 | `0a0821207ec228969ada2a7e4324697771cbbc24a929f557c64ef72253e3d007e3c35000ab82461e49287ec757ade3ed` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T164764A03ECA555E9C1ADE23586639152BB717C484B3123D73BA0F3286F76BE06EB9350` |
| SSDEEP | `49152:ahB6b3sj6bY8o1seLLoNuYL7LwzHo+1PVU473HMyCfQk3EnmWO5FmvB9VVUBGvNf:arnfRLOuHzl73MfUUFpeuykvOS8tEs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_4f79369b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a"
    family = "unknown"
    file_name = "4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:48:13"
  condition:
    hash.sha256(0, filesize) == "4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a"
}
```

### Sample 42: `bb9068d126b4a73d`

| Field | Value |
|---|---|
| SHA-256 | `bb9068d126b4a73d92bd8e5bc2ccba4a8ca4ad912778d7134cca8a767d9d43a6` |
| Family label | `unknown` |
| File name | `myc2-agent-linux-mipsle-softfloat` |
| File type | `elf` |
| First seen | `2026-12-24 02:47:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6f63cf6a5cd2505868ed0cfb5478755` |
| SHA-1 | `22492c8130919c2a42460db48a7b97c95b297a3a` |
| SHA-256 | `bb9068d126b4a73d92bd8e5bc2ccba4a8ca4ad912778d7134cca8a767d9d43a6` |
| SHA3-384 | `bf57f3c514d707083f94007ab9468865ae1b8441ce6a73859de323b625750d8c1d94caa4c356775d97816a605fd39448` |
| TLSH | `T12FD553686DC53BFAC82D8E3890EECE9612B41E1441F1457962A5DE89BD47238BF47CCC` |
| SSDEEP | `24576:5nqFcK4XjiLNSySkWAfmcEZJ0az6Jso62g5Uc2B/t/w8N2UddRoE1:syZAO3BU79NN22F` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_bb9068d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9068d126b4a73d92bd8e5bc2ccba4a8ca4ad912778d7134cca8a767d9d43a6"
    family = "unknown"
    file_name = "myc2-agent-linux-mipsle-softfloat"
    file_type = "elf"
    first_seen = "2026-12-24 02:47:06"
  condition:
    hash.sha256(0, filesize) == "bb9068d126b4a73d92bd8e5bc2ccba4a8ca4ad912778d7134cca8a767d9d43a6"
}
```

### Sample 43: `9a2c792c964275f9`

| Field | Value |
|---|---|
| SHA-256 | `9a2c792c964275f9046a0ad2e29ea6c98a6da71602b04ab625f47c222f113f52` |
| Family label | `unknown` |
| File name | `macho_9a2c792c9642.bin` |
| File type | `macho` |
| First seen | `2026-12-24 02:46:26` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7fc314fe000f9b86c52914dfe44acb50` |
| SHA-1 | `1e3fea193a558e44d4af7bde3396451595e4602e` |
| SHA-256 | `9a2c792c964275f9046a0ad2e29ea6c98a6da71602b04ab625f47c222f113f52` |
| SHA3-384 | `6406fbd2ad5d37dc6d3fe1a7efbead32e359ec59b7d94cfcfed57418577738389acb3d2d7552b43bb6b32a46d571df80` |
| TLSH | `T1E70612208E6F5197C4411033ACEA4B194B702AB0CD4EFCEA5326E366DF3A2D3B65557B` |
| SSDEEP | `49152:euS1JHQlruKjcR1wmR76Zdw/w/4eIAD6sA0lJk7n2mVnQt1G9w344wo:euSIuKTQ0/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_9a2c792c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a2c792c964275f9046a0ad2e29ea6c98a6da71602b04ab625f47c222f113f52"
    family = "unknown"
    file_name = "macho_9a2c792c9642.bin"
    file_type = "macho"
    first_seen = "2026-12-24 02:46:26"
  condition:
    hash.sha256(0, filesize) == "9a2c792c964275f9046a0ad2e29ea6c98a6da71602b04ab625f47c222f113f52"
}
```

### Sample 44: `fc81701b39148027`

| Field | Value |
|---|---|
| SHA-256 | `fc81701b391480275210def8123bc75e3750df1438f5fe5f6fd587f87a253fe1` |
| Family label | `unknown` |
| File name | `myc2-agent-linux-ppc64` |
| File type | `elf` |
| First seen | `2026-12-24 02:46:10` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d734f59a17094f9d9f4bb6de4defc835` |
| SHA-1 | `3d00c6cf2bb69873734406f787d92f9fed0d130a` |
| SHA-256 | `fc81701b391480275210def8123bc75e3750df1438f5fe5f6fd587f87a253fe1` |
| SHA3-384 | `cf849fe8029fc0ddb5b51fa909a8fc1949f754c7021360dcd2e7586985b1daf0e720d8f40ba755b6fd4459a2088fa7af` |
| TLSH | `T16DB66C90F748A22ADD4A0E3284A30B74B3615D45C2F5C96F4705F76B05B2BFA6A4EFD0` |
| SSDEEP | `196608:06UMc+CYstGzFX+Zv+JTIHrZ1cBPlanp9RnLhFwlCkpdSgiMM65p+U8gIZy4LQ5f:QfnxZ3onWRwuiDfCwER4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_fc81701b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc81701b391480275210def8123bc75e3750df1438f5fe5f6fd587f87a253fe1"
    family = "unknown"
    file_name = "myc2-agent-linux-ppc64"
    file_type = "elf"
    first_seen = "2026-12-24 02:46:10"
  condition:
    hash.sha256(0, filesize) == "fc81701b391480275210def8123bc75e3750df1438f5fe5f6fd587f87a253fe1"
}
```

### Sample 45: `281c4c72f2e87e86`

| Field | Value |
|---|---|
| SHA-256 | `281c4c72f2e87e86847c2cb8a54bc5c6fa4e64b10bfd1c62d7522a12813bf399` |
| Family label | `unknown` |
| File name | `vczhiq` |
| File type | `elf` |
| First seen | `2026-12-24 02:46:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec509c508a7035bab489d2a0dea5ba66` |
| SHA-1 | `c5d2c8d98383b3cc44e1623b61535f711fcf0698` |
| SHA-256 | `281c4c72f2e87e86847c2cb8a54bc5c6fa4e64b10bfd1c62d7522a12813bf399` |
| SHA3-384 | `9a762374503c317219725a8d93509906f0be6a1a76b8c08c025a0a226a8b809d332603ad969a80f358ceafbaa6283dea` |
| TLSH | `T19BA554589DC52BF6C82E8F3894EECD9A06B41A5445F1897915A4DE8ABC07338BF47CCC` |
| SSDEEP | `24576:IYhtdr8hvXmocE0VvaYoH4RH7+q23uGvhONjyqUlok:7evMnVzhMln` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_281c4c72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "281c4c72f2e87e86847c2cb8a54bc5c6fa4e64b10bfd1c62d7522a12813bf399"
    family = "unknown"
    file_name = "vczhiq"
    file_type = "elf"
    first_seen = "2026-12-24 02:46:06"
  condition:
    hash.sha256(0, filesize) == "281c4c72f2e87e86847c2cb8a54bc5c6fa4e64b10bfd1c62d7522a12813bf399"
}
```

### Sample 46: `3f87939a30bbe77f`

| Field | Value |
|---|---|
| SHA-256 | `3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18` |
| Family label | `unknown` |
| File name | `myc2-agent-linux-386` |
| File type | `elf` |
| First seen | `2026-12-24 02:46:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb42f73d7cacfcc55ff25c5778810b12` |
| SHA-1 | `f52527ddc595fa9166c0162fd531ae7591b2e10c` |
| SHA-256 | `3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18` |
| SHA3-384 | `7cb197b36e175d8d29346194e9166ebd4f0ac0e721e670ceea3437ec10d50c82dc73a0d3c03630fc4f51853057769fb2` |
| TLSH | `T135C5B6A4EECF00F6F9035D7055AFB23F673116058738EED3DA801E42E52BAD6543A16A` |
| TELFHASH | `t1cdd2ddb3099ca4ec67e0851787af7520cff6e03326d1287159e7b8c1ea72d139636978` |
| SSDEEP | `24576:BL3Yma6WkTk99gRr2IGydejsZQqViDpYJZzml7NhA5A6cEvVA8K9MX8VOewDjQTC:empoY5I4Vy/CwYMvuWCSvuFPub0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_3f87939a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18"
    family = "unknown"
    file_name = "myc2-agent-linux-386"
    file_type = "elf"
    first_seen = "2026-12-24 02:46:04"
  condition:
    hash.sha256(0, filesize) == "3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18"
}
```

### Sample 47: `6fa8ad40489a6b82`

| Field | Value |
|---|---|
| SHA-256 | `6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5` |
| Family label | `MeshAgent` |
| File name | `6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:44:20` |
| Reporter | `Tuxxin` |
| Tags | `exe, MeshAgent, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b8c50db80526140c34427f4f6ceccd1` |
| SHA-1 | `7cc18f90236576be5a87b289649bc3d12d0d45ea` |
| SHA-256 | `6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5` |
| SHA3-384 | `e779497e6e74cbae8a07191f2dc82b3ca3a9b6476c4bca3572cdd31196a3af7672a8168efe427a274994573efc5da143` |
| IMPHASH | `1beb656f21b9419cba7deef0272fc88b` |
| TLSH | `T144F57CD2A7A600E8E977F23CC9568517E7F2B81713709BCF25A44A660F236D12B3E741` |
| SSDEEP | `49152:lMSGj9zai9bsddr7AaPcZumeRQyKpzSPQBcnMFvf8AC4Z78bRwlI5fM:ud9AddBcryO3cICgI9M` |
| ICON-DHASH | `989a92d8d8daf2c0` |

#### Technical Assessment

- The sample is tracked as `MeshAgent` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_MeshAgent_047_6fa8ad40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5"
    family = "MeshAgent"
    file_name = "6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:44:20"
  condition:
    hash.sha256(0, filesize) == "6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5"
}
```

### Sample 48: `afa66ab282cec08c`

| Field | Value |
|---|---|
| SHA-256 | `afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511` |
| Family label | `ConnectWise` |
| File name | `afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511.msi` |
| File type | `msi` |
| First seen | `2026-12-24 02:44:13` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `25a91839cab21785765d55fbaa16455b` |
| SHA-1 | `48bf934967a4be7a26d0cb0061eac75bad4de1f7` |
| SHA-256 | `afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511` |
| SHA3-384 | `86821adf40013820cc37a6d65a79d7dfefd27859b4d16f233692fed7ba8b3cb858066cf4113b4f15e1ec6382be2d1b09` |
| TLSH | `T1E6A6232027F99129F1FA0739EE3992B529767D109B23C16F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:kMOo/K6Sdr3tyiCFKpj10OMOo/K6Sdr3t+MOo/K6Sdr3tXMOo/K6Sdr3t:kyK6cI1K70OyK6cUyK6cZyK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_048_afa66ab2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511"
    family = "ConnectWise"
    file_name = "afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511.msi"
    file_type = "msi"
    first_seen = "2026-12-24 02:44:13"
  condition:
    hash.sha256(0, filesize) == "afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511"
}
```

### Sample 49: `ac6aa4c158136c79`

| Field | Value |
|---|---|
| SHA-256 | `ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053` |
| Family label | `unknown` |
| File name | `ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053` |
| File type | `sh` |
| First seen | `2026-12-24 02:42:53` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0aa2656f6ee18900580774a0fdc08a8b` |
| SHA-1 | `add09b95c180347108208cab839559da3e591a16` |
| SHA-256 | `ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053` |
| SHA3-384 | `5803dfea63e073faf9bca14a52b0126582fc932ef32e1f5b5717cf66cc02fa4ce703b03a5a9f55f2c7a7194fe4923e9c` |
| TLSH | `T146E09BFD6C384825714DEA7CF64904D59D83453F5D61215992F20D16A03D239623C23D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPxc+nCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XxlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_ac6aa4c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053"
    family = "unknown"
    file_name = "ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053"
    file_type = "sh"
    first_seen = "2026-12-24 02:42:53"
  condition:
    hash.sha256(0, filesize) == "ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053"
}
```

### Sample 50: `b02266069307ed2c`

| Field | Value |
|---|---|
| SHA-256 | `b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93` |
| Family label | `unknown` |
| File name | `b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93` |
| File type | `elf` |
| First seen | `2026-12-24 02:42:49` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9705fba609b5e6a014bf669773d3071b` |
| SHA-1 | `224c07fef1c8882e9eb8530f764abed404485fd6` |
| SHA-256 | `b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93` |
| SHA3-384 | `bd2c19ffc78fcbce1ddf27c518f752d5e0c9d97c4af8a0bc464276a92e9664383fe60004cf4462abeef279187cc03ac6` |
| TLSH | `T1CEA64953EC9514E8C0AED230CAB69253BB71BC494B3123D72B54F6242F73BD4AAB9714` |
| TELFHASH | `t18f5276714abd35b5b2a6d910b3a2b4f495372ca562f934f11063e984ffc1e801ca6c7b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:R+aWn69Z4ZdE/0D5cQ1ROd/GY2ggUhLzm4/Uy4FW4RY98znB2o+xWgJTZevHtF8I:R269wzD5y6yDWFXgFevHXoG+1unOv6EI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_b0226606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93"
    family = "unknown"
    file_name = "b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93"
    file_type = "elf"
    first_seen = "2026-12-24 02:42:49"
  condition:
    hash.sha256(0, filesize) == "b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93"
}
```

### Sample 51: `4f69a9b23deac98f`

| Field | Value |
|---|---|
| SHA-256 | `4f69a9b23deac98f5455d53a7b274a231510861255442486526177879e66f5dd` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:41:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9161ba16ddde52d886a142dd8457fe20` |
| SHA-1 | `c7918fe6c256e53490ed6450cc69f12f125b23d1` |
| SHA-256 | `4f69a9b23deac98f5455d53a7b274a231510861255442486526177879e66f5dd` |
| SHA3-384 | `034ba34626d3917af498c8bf6081a3e103cfda96e20a2c84c219269ceca7a4010341f70871a88fc73d2ea88ff8a82f11` |
| TLSH | `T174556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS/:SDjxB4m5n8XlaPWi+d+a4TjxQP4J` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_051_4f69a9b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f69a9b23deac98f5455d53a7b274a231510861255442486526177879e66f5dd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:41:03"
  condition:
    hash.sha256(0, filesize) == "4f69a9b23deac98f5455d53a7b274a231510861255442486526177879e66f5dd"
}
```

### Sample 52: `56be0cbcc85ed372`

| Field | Value |
|---|---|
| SHA-256 | `56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038` |
| Family label | `unknown` |
| File name | `56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:39:05` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bb427a41325f8c4605e36a8a989246ef` |
| SHA-1 | `5c70f7c83739bff4113ed67bbe8136cb06935840` |
| SHA-256 | `56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038` |
| SHA3-384 | `64e8f3771be4d9a92191dd92d7b43c263637f941a6319582543366cfcdf4b8c5ed799d30f260c56688608a5de3d387c2` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T19A03AE50B7F9D42FE0FE0F7D4AF286A14FB9B5625F22CB5F2C90060A4E12B01C990726` |
| SSDEEP | `768:hwyNF6kVCtTzUCaw61nV2rz+sQEisDp0WOBMVqf6:OO4kV4TzUT/lV2r3R1qPO` |
| ICON-DHASH | `8e7533b2cc556927` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_56be0cbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038"
    family = "unknown"
    file_name = "56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:39:05"
  condition:
    hash.sha256(0, filesize) == "56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038"
}
```

### Sample 53: `94c0d0774310d60d`

| Field | Value |
|---|---|
| SHA-256 | `94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10` |
| Family label | `ConnectWise` |
| File name | `94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10.msi` |
| File type | `msi` |
| First seen | `2026-12-24 02:38:01` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19d6666453d2c8e20b0722f67e34cfce` |
| SHA-1 | `c431e3098248a628147bfecaa3f0bab7358277eb` |
| SHA-256 | `94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10` |
| SHA3-384 | `125e90e80be792f8b3ed330c31748947c9b5f139667a69273cbe7500a4b9d428552df0e042dfa9802808a87663a3187e` |
| TLSH | `T19EA6232027F99129F1FA0639EE3992B529767D10DB23D06F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:bMOo/K6Sdr3t0iCFKpj10SMOo/K6Sdr3t+MOo/K6Sdr3tLMOo/K6Sdr3t:byK6c61K70SyK6cUyK6c1yK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_053_94c0d077
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10"
    family = "ConnectWise"
    file_name = "94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10.msi"
    file_type = "msi"
    first_seen = "2026-12-24 02:38:01"
  condition:
    hash.sha256(0, filesize) == "94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10"
}
```

### Sample 54: `0050ac8287223098`

| Field | Value |
|---|---|
| SHA-256 | `0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05` |
| Family label | `unknown` |
| File name | `0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05` |
| File type | `sh` |
| First seen | `2026-12-24 02:36:54` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `140f74a769b6177f6c34cee3834677ba` |
| SHA-1 | `9fa177422e6e2fbf77c2bc500e64cef5bd56665c` |
| SHA-256 | `0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05` |
| SHA3-384 | `8e3c746f18492cf327c583c0c9370378761068ba881a45d134e15b08fd6d067a7fcd60e6ae956a757af62429064e5f25` |
| TLSH | `T177A3E955F8E4DD70264DC57C5CCA880D754A5A1B06183C29F82EB46C3F7CBA8B1F63AA` |
| SSDEEP | `3072:/hy51CoFgFzJJ/avIxfSpS8zm7mgFgFibRG:/U51CDJJ/avIxfSzm7mmG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_0050ac82
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05"
    family = "unknown"
    file_name = "0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05"
    file_type = "sh"
    first_seen = "2026-12-24 02:36:54"
  condition:
    hash.sha256(0, filesize) == "0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05"
}
```

### Sample 55: `5015f7486f6b7b66`

| Field | Value |
|---|---|
| SHA-256 | `5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3` |
| Family label | `ConnectWise` |
| File name | `5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:36:30` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a12e2051655b4f2a1d394d1950ae2b4` |
| SHA-1 | `15e2a0fe4c0d9ca445040537874ee39a82f8afca` |
| SHA-256 | `5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3` |
| SHA3-384 | `51f4bee2eceddded92febe03cb503a3b90c5cb5e6957d3e5e034077247fc5c698415d9cde7c579d2121d9e3fc804d3b8` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1C3E61210B3E65175E5FF0778E93AA2655A72BC054B12C2AF5394796E2D32BC08B313B3` |
| SSDEEP | `196608:JmfefPaMOo/K6Sdr3tKiCFKpj104MOo/K6Sdr3tXMOo/K6Sdr3taMOo/K6Sdr3tb:wyK6cQ1K704yK6cxyK6c8yK6cHyK6cV` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_055_5015f748
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3"
    family = "ConnectWise"
    file_name = "5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:36:30"
  condition:
    hash.sha256(0, filesize) == "5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3"
}
```

### Sample 56: `b63605120456cffb`

| Field | Value |
|---|---|
| SHA-256 | `b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b` |
| Family label | `unknown` |
| File name | `b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:36:19` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41907c397e19961e82ecd2581212fbf6` |
| SHA-1 | `78b9cef81bf329310ebe4973f1f1a9ddf5b22ce9` |
| SHA-256 | `b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b` |
| SHA3-384 | `82623d8437e01b1b6d8e67f494b5e67cf320791d2af4952098bb6c8d3bf3ded936666ef1f8c38587bf3fb56636c49252` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1EF14238592F85419EC9E87B48C0663273454636FA734B12E33F8A3947A2E13D5A63FB1` |
| SSDEEP | `3072:OXM1B2svbwWsLkWi0LRmInC5ab8ji1s+9ucHoqMFZ2ywwZW1EHjU+/UN1vP5Rge:Sg2SCkWhmiC5PVYIl+AZb/I5R` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_b6360512
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b"
    family = "unknown"
    file_name = "b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:36:19"
  condition:
    hash.sha256(0, filesize) == "b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b"
}
```

### Sample 57: `d39dc449c00c58f2`

| Field | Value |
|---|---|
| SHA-256 | `d39dc449c00c58f231ab22757f67ae79849d1a3cd37f5bb34e56c3e2bac41c60` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-24 02:36:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f73784ba8d0c7bc69715d1554f0f043` |
| SHA-1 | `8260e4999b84b2930111fc22ff19c682e07d792d` |
| SHA-256 | `d39dc449c00c58f231ab22757f67ae79849d1a3cd37f5bb34e56c3e2bac41c60` |
| SHA3-384 | `88deb39496514e19ceafba87fdad9d18e18ce92c2cf5c2307414c41ca2dcad68c01ef5307da09499377b457ad2b16562` |
| TLSH | `T1C7A33A95FC519613CAD526B7FA1E428C371707F8E2EA72039D296F21378B85A0F3B542` |
| TELFHASH | `t1d2212330df50199897d44665e1ceb116abb930be6e253c03b3a1fe5e9d036e3b43950a` |
| SSDEEP | `1536:YMH1EuuT/BRxy4JQVPV7NQBzVvK0qBqgLI5n1Wm2zhy5/v0R+kYLvAd:YMLduA7QBzVS0wqgUlYFy5kMvY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_d39dc449
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d39dc449c00c58f231ab22757f67ae79849d1a3cd37f5bb34e56c3e2bac41c60"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-24 02:36:03"
  condition:
    hash.sha256(0, filesize) == "d39dc449c00c58f231ab22757f67ae79849d1a3cd37f5bb34e56c3e2bac41c60"
}
```

### Sample 58: `69b66b8a05821a87`

| Field | Value |
|---|---|
| SHA-256 | `69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9` |
| Family label | `unknown` |
| File name | `69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9.sh` |
| File type | `sh` |
| First seen | `2026-12-24 02:34:07` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11ce0231d17a951c7e7605ff579cb965` |
| SHA-1 | `f90ee5fb7c0c679995e766384ef04811c782f813` |
| SHA-256 | `69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9` |
| SHA3-384 | `ae3fb785ea336886a405b86f773bc9b5abf492b0e020d328e0faccc74dedcd25e2bb969f098b04259a6b2771de307a14` |
| TLSH | `T13C21CB7415F10C332A246680B3776B557F72EC4749A362CC38EE5E396F97B02A1AF411` |
| SSDEEP | `24:cnnRUR8fARW5wt9HHIuCzCRpYdZe63NmUKLUlc9HH/+Gplc9HHVeN:cnRu9RLXnB6g63NtlwnmGplwns` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_69b66b8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9"
    family = "unknown"
    file_name = "69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9.sh"
    file_type = "sh"
    first_seen = "2026-12-24 02:34:07"
  condition:
    hash.sha256(0, filesize) == "69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9"
}
```

### Sample 59: `607e4d6a846e6dd4`

| Field | Value |
|---|---|
| SHA-256 | `607e4d6a846e6dd4baf2dba40ba7d48669c23532b3a4520eb2f4e0e6185d2bf6` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:34:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3128d600a9557c6a38224a3e965f305` |
| SHA-1 | `8424b6181ccd7f8f65e8897f254a5b56d0d69c26` |
| SHA-256 | `607e4d6a846e6dd4baf2dba40ba7d48669c23532b3a4520eb2f4e0e6185d2bf6` |
| SHA3-384 | `e4ca300c76ecfff4325724d35d97b57e6bd25f14556b698a8334b467a6dceea9e2ce3beaf244d5b3e2f67af9bbbecac7` |
| TLSH | `T1DD556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS2:SDjxB4m5n8XlaPWi+d+a4TjxQP44` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_059_607e4d6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "607e4d6a846e6dd4baf2dba40ba7d48669c23532b3a4520eb2f4e0e6185d2bf6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:34:04"
  condition:
    hash.sha256(0, filesize) == "607e4d6a846e6dd4baf2dba40ba7d48669c23532b3a4520eb2f4e0e6185d2bf6"
}
```

### Sample 60: `8122048e3afa25f7`

| Field | Value |
|---|---|
| SHA-256 | `8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217` |
| Family label | `ConnectWise` |
| File name | `8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:32:05` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c36382945bc1ba91bf50134b0936678e` |
| SHA-1 | `fc1569f4e839eb781ec17e3433f4b69aad0930b9` |
| SHA-256 | `8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217` |
| SHA3-384 | `002a05c6504e6ffa117681272a6583b8dd48ee9564795f9c563a27a4678e18336d50aed5e34688fa75a84d055cf226dc` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1A4E61210B3E65175E5FF0778E93AA2655A72BC054B12C2AF5394796E2D32BC08B313B3` |
| SSDEEP | `196608:/mfefPiMOo/K6Sdr3tGiCFKpj10pMOo/K6Sdr3tXMOo/K6Sdr3taMOo/K6Sdr3tz:uyK6co1K70pyK6cxyK6c8yK6cdyK6cr` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_060_8122048e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217"
    family = "ConnectWise"
    file_name = "8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:32:05"
  condition:
    hash.sha256(0, filesize) == "8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217"
}
```

### Sample 61: `f23e199be65ecc67`

| Field | Value |
|---|---|
| SHA-256 | `f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f` |
| Family label | `njrat` |
| File name | `1b39c6b97178cf796864c5dcd544eaaa.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:30:11` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1b39c6b97178cf796864c5dcd544eaaa` |
| SHA-1 | `793da54254588e684b38d3350e5d0f0ac2c4e6d7` |
| SHA-256 | `f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f` |
| SHA3-384 | `29a82ae7f7e6c4b660f5ce9bd97e55b6789df5533a076e5e0e640c86d3bccbf9236ed7b007994fbadbcfe0a64dcf4321` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1DAF20609B7A88315C3ED4A7C0AB2A31487B1F6CBD851DB4F1DE920CE5E136D46641AFE` |
| SSDEEP | `768:Z6MUqoXarhPQmy0CWQuHqWAaa9WwuHqNA:Z6MUzTevZHzaA5H` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_061_f23e199b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f"
    family = "njrat"
    file_name = "1b39c6b97178cf796864c5dcd544eaaa.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:30:11"
  condition:
    hash.sha256(0, filesize) == "f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f"
}
```

### Sample 62: `7f77d7e5404bfb83`

| Field | Value |
|---|---|
| SHA-256 | `7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34` |
| Family label | `unknown` |
| File name | `7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:27:39` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `055969927532c3dfb1f20adf39da135c` |
| SHA-1 | `1a805954690308ac42645f11190f9456151c6236` |
| SHA-256 | `7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34` |
| SHA3-384 | `c2a50e1449f5127b57deaac3dc08fa6455a404cda0a35b3eb3b606d03548293efaf2d361cfe38a44388f5bb2c490cc3e` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T1ADB63947E8A541E8C0ADC575C6669512BB713C898F3063E76B50BB243F37BE0AEB9704` |
| SSDEEP | `98304:Y5QOxp8SeUMheIejdiWuk3zPv8Eq/TEgsvrTvfvnvGvdv+vpvkv3vh+y2yQmCx0F:Y5Z970WWtsIrQmCxNm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_7f77d7e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34"
    family = "unknown"
    file_name = "7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:27:39"
  condition:
    hash.sha256(0, filesize) == "7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34"
}
```

### Sample 63: `20985abae08885a7`

| Field | Value |
|---|---|
| SHA-256 | `20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807` |
| Family label | `WannaCry` |
| File name | `51fea7ff63e2b854df38ca14ddfec429` |
| File type | `dll` |
| First seen | `2026-12-24 02:24:34` |
| Reporter | `malwareontap` |
| Tags | `dionaea, dll, honeypot, pe, WannaCry, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51fea7ff63e2b854df38ca14ddfec429` |
| SHA-1 | `e89277d5297ec60730520f3bd42f243a0cb33717` |
| SHA-256 | `20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807` |
| SHA3-384 | `690d8fc817ddd5634c1870d210ebd28aaccf32a116faad6d814094a21f2e3ea9335011fde652ccc3a769acb92e195be8` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T14D36332A54AC71F8D0095B70A4B749566BFB3C68B2F6570F8BD887BF0C637A52F28501` |
| SSDEEP | `98304:+DqPoBhz1aRxcSUpWSdOLZSPe/3R8yAVp2H:+DqPe1CxcaiOLhvR8yc4H` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_063_20985aba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807"
    family = "WannaCry"
    file_name = "51fea7ff63e2b854df38ca14ddfec429"
    file_type = "dll"
    first_seen = "2026-12-24 02:24:34"
  condition:
    hash.sha256(0, filesize) == "20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807"
}
```

### Sample 64: `7b3eed3a7ad44adb`

| Field | Value |
|---|---|
| SHA-256 | `7b3eed3a7ad44adb3f1cee7133b175bad0cf7126d19d231df96922dd0bc658d9` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:24:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `da4c97718fd73eea64e8890a27c72ab6` |
| SHA-1 | `07728487d967016e3497d196eec88044aaccbadf` |
| SHA-256 | `7b3eed3a7ad44adb3f1cee7133b175bad0cf7126d19d231df96922dd0bc658d9` |
| SHA3-384 | `7bdfbf4adf886ce40cb5a391698293d353309da3aeac9aa94ff05a3e5b10ff054e1f0f3534ae8afd572fef31b40b6027` |
| TLSH | `T176556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSJ:SDjxB4m5n8XlaPWi+d+a4TjxQP4r` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_064_7b3eed3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b3eed3a7ad44adb3f1cee7133b175bad0cf7126d19d231df96922dd0bc658d9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:24:04"
  condition:
    hash.sha256(0, filesize) == "7b3eed3a7ad44adb3f1cee7133b175bad0cf7126d19d231df96922dd0bc658d9"
}
```

### Sample 65: `f53505dba37758af`

| Field | Value |
|---|---|
| SHA-256 | `f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7` |
| Family label | `unknown` |
| File name | `f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:23:31` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `409727c2178c66170192e1b3f52be8f9` |
| SHA-1 | `59a9b5c4702a8314ebead6e1e47849119c1c2d17` |
| SHA-256 | `f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7` |
| SHA3-384 | `d3ac5a4df15c3dd4b65b2c74f709c099626d1628775667152217da5d7aa7a6558226d9f480996c196c559bd230eece4b` |
| TLSH | `T10B66BE31724AC43BD96201B1192C9E9F9129BE350BB255CBB3CC2E6E1FB55C21736E27` |
| SSDEEP | `196608:2/PdfTUHNY/5oe3UdNWVx78NpBXBhETYP05:2/VfTKCxoezVGNXxq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_f53505db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7"
    family = "unknown"
    file_name = "f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:23:31"
  condition:
    hash.sha256(0, filesize) == "f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7"
}
```

### Sample 66: `8909c7c1eedd44bf`

| Field | Value |
|---|---|
| SHA-256 | `8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:23:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e39f6282682d28570a4a91af78cb86b` |
| SHA-1 | `05aea8a042e48a6b546d9b081f7187f2b507b2e5` |
| SHA-256 | `8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38` |
| SHA3-384 | `e5593f6f8fc5c2c50bb2b1aa1effcd6dddf55dbfda065a2c83aa4d5a658e368e8024ccb143b1599851e126f95d39bb1c` |
| TLSH | `T1BC556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSc:SDjxB4m5n8XlaPWi+d+a4TjxQP4O` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_066_8909c7c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:23:04"
  condition:
    hash.sha256(0, filesize) == "8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38"
}
```

### Sample 67: `cfe26e317bfd8ce4`

| Field | Value |
|---|---|
| SHA-256 | `cfe26e317bfd8ce4ba0d3f70bd341caf0cd8b48c48cfac939c2a91f697b00980` |
| Family label | `Mirai` |
| File name | `nklsh4` |
| File type | `elf` |
| First seen | `2026-12-24 02:20:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2eb379fd357800a6f97951bad927fd1` |
| SHA-1 | `01bf0f7f959b6b8512f819d561e16274665ce3a8` |
| SHA-256 | `cfe26e317bfd8ce4ba0d3f70bd341caf0cd8b48c48cfac939c2a91f697b00980` |
| SHA3-384 | `089a988271296da4b17abe8e252d535b49f0c8f5260f0eb80e3ffe8309a301d703590de5f818d7115d950ae27404b21d` |
| TLSH | `T1FC83AF62D9692E54D41997F0B0B18F3C4713D890834B1DFE99B6C2AA50C7EE8F24A7F4` |
| SSDEEP | `1536:9/fo3QJ8qN9RjF6ODFKriWvStoUKRaFU77DpqCZG2z:Rfo1mdF6UFKriZtobRnDpqwz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_cfe26e31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfe26e317bfd8ce4ba0d3f70bd341caf0cd8b48c48cfac939c2a91f697b00980"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-24 02:20:04"
  condition:
    hash.sha256(0, filesize) == "cfe26e317bfd8ce4ba0d3f70bd341caf0cd8b48c48cfac939c2a91f697b00980"
}
```

### Sample 68: `e672c2ac27d66408`

| Field | Value |
|---|---|
| SHA-256 | `e672c2ac27d6640888fe6ab31614d5ab57c1c08e5d01a8fd558e5331569e8567` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:19:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62e32d77bf6ba8c7afe17718bea715ae` |
| SHA-1 | `efd2b6d34cf0109747c9f6c068a0f6db6eea9aa0` |
| SHA-256 | `e672c2ac27d6640888fe6ab31614d5ab57c1c08e5d01a8fd558e5331569e8567` |
| SHA3-384 | `d0b7cbcc57853321c3de102b02a79be9b5316dd619aaf9a4dc64bf93589879fe2fc404f403927c4a06abea679a0fdba4` |
| TLSH | `T12D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS2:SDjxB4m5n8XlaPWi+d+a4TjxQP4g` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_068_e672c2ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e672c2ac27d6640888fe6ab31614d5ab57c1c08e5d01a8fd558e5331569e8567"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:19:04"
  condition:
    hash.sha256(0, filesize) == "e672c2ac27d6640888fe6ab31614d5ab57c1c08e5d01a8fd558e5331569e8567"
}
```

### Sample 69: `b7c58030c8048344`

| Field | Value |
|---|---|
| SHA-256 | `b7c58030c8048344a7348c88ac23821732c1034b04ead3d668af5dacf6889fba` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:18:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f29764654e8ae34089dc076298b905ec` |
| SHA-1 | `5c66c8f532b77fd5806b466cf10eaea351520acf` |
| SHA-256 | `b7c58030c8048344a7348c88ac23821732c1034b04ead3d668af5dacf6889fba` |
| SHA3-384 | `d629d01d380b47d7b2b42632caa41809861d248118dac42cdd3698c411769f6aa57f2389b2ff7c7f61c5bf0ee9cc5638` |
| TLSH | `T1E9556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSJ:SDjxB4m5n8XlaPWi+d+a4TjxQP4T` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_069_b7c58030
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7c58030c8048344a7348c88ac23821732c1034b04ead3d668af5dacf6889fba"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:18:03"
  condition:
    hash.sha256(0, filesize) == "b7c58030c8048344a7348c88ac23821732c1034b04ead3d668af5dacf6889fba"
}
```

### Sample 70: `258d38f5122df44a`

| Field | Value |
|---|---|
| SHA-256 | `258d38f5122df44ad76b7fda96706320c42b523e1b1950c9755eb7a5600e0f74` |
| Family label | `unknown` |
| File name | `winx64-Setup-HLelo-GPT_x188.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:17:40` |
| Reporter | `CNGaoLing` |
| Tags | `exe, SilverFox, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dce0ad7fa3e536ff47a185bc8bdffd33` |
| SHA-1 | `5522b4fd4fdc118de0e32164001f1826cf36000b` |
| SHA-256 | `258d38f5122df44ad76b7fda96706320c42b523e1b1950c9755eb7a5600e0f74` |
| SHA3-384 | `c705121eba84a6175aded82c91382f321f888f479534302d8accdc08a9912e589d06a980b0016a67e753b4f114ecac91` |
| IMPHASH | `5a594319a0d69dbc452e748bcf05892e` |
| TLSH | `T17C5833BBF068613FC8AF1E3007B296A0A8B7357AA746DC1A6FF4454CCB665604F36705` |
| SSDEEP | `3145728:NiQPj+T9CHBsKFYKthTffaHvLT+VrjMmJHD5Qeb:AQLG9QoKthw03MSj5/b` |
| ICON-DHASH | `007969cccc719244` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_258d38f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "258d38f5122df44ad76b7fda96706320c42b523e1b1950c9755eb7a5600e0f74"
    family = "unknown"
    file_name = "winx64-Setup-HLelo-GPT_x188.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:17:40"
  condition:
    hash.sha256(0, filesize) == "258d38f5122df44ad76b7fda96706320c42b523e1b1950c9755eb7a5600e0f74"
}
```

### Sample 71: `384509054281a58c`

| Field | Value |
|---|---|
| SHA-256 | `384509054281a58cff91935d642832d6a914ebce0cbdb1bd1ae1094844df37c5` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-24 02:15:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2913b7e5d90cc342fbf10adfb3a2fbd0` |
| SHA-1 | `295f451c9f459ce1fe3442705af6ccfe6e075555` |
| SHA-256 | `384509054281a58cff91935d642832d6a914ebce0cbdb1bd1ae1094844df37c5` |
| SHA3-384 | `14219d7ad4a1a5588a04a08c29bc75cf0da548284cfa69efc82bff6c99b813017f7e2d980020cc92c6e76ae819519114` |
| TLSH | `T12DB35C32BD7A192BC4D0A87621F78331F2F6978520BC851E3EA20E8DEF5565032577B9` |
| SSDEEP | `1536:gPlcOk63Proq9WVtoAXu7XSVrGf8qxcYhnsccgt8hMNW55ZdxGtcb:gPlXDroLLqSVExPWhMNwXjb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_38450905
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "384509054281a58cff91935d642832d6a914ebce0cbdb1bd1ae1094844df37c5"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-24 02:15:04"
  condition:
    hash.sha256(0, filesize) == "384509054281a58cff91935d642832d6a914ebce0cbdb1bd1ae1094844df37c5"
}
```

### Sample 72: `6245dcdaca672c19`

| Field | Value |
|---|---|
| SHA-256 | `6245dcdaca672c19ce72f63a88d2c97a9b7b087046e9fbfc7eea15edbddb3235` |
| Family label | `unknown` |
| File name | `Hello-GPTwin6.4.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:13:56` |
| Reporter | `CNGaoLing` |
| Tags | `exe, SilverFox, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19f73645b2a8d7bc8ebc184b40b9ce1e` |
| SHA-1 | `b5910b06f216adb8cd9f30ac449ce467e381020c` |
| SHA-256 | `6245dcdaca672c19ce72f63a88d2c97a9b7b087046e9fbfc7eea15edbddb3235` |
| SHA3-384 | `5baeeb92b1685f158c62db9bd375c392a9359aa16f9b602a7107ee7996f04cc448bb421103c09cd959eb292cf1511848` |
| IMPHASH | `e8ac1646024d52d1534a88da2e8037cd` |
| TLSH | `T161783322E409133BD4AB95304662D95594BB3276E76ADC63EDB44E8C8F3B5201F3EB07` |
| SSDEEP | `3145728:PQauPr2yr2Dir6cMjR5cO+9X3j9hiLrL5/OHtZTNkLg+fPB:oao2NirsRHYj9hWyRkLlf5` |
| ICON-DHASH | `1d6c3797676a1b19` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_6245dcda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6245dcdaca672c19ce72f63a88d2c97a9b7b087046e9fbfc7eea15edbddb3235"
    family = "unknown"
    file_name = "Hello-GPTwin6.4.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:13:56"
  condition:
    hash.sha256(0, filesize) == "6245dcdaca672c19ce72f63a88d2c97a9b7b087046e9fbfc7eea15edbddb3235"
}
```

### Sample 73: `57dfed20a3a14454`

| Field | Value |
|---|---|
| SHA-256 | `57dfed20a3a144546c38f0d382ffc3d1196143413b702cb91819b852a116a604` |
| Family label | `unknown` |
| File name | `HelloGPT_14559_x64.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:10:38` |
| Reporter | `CNGaoLing` |
| Tags | `exe, SegmentXorLoader, SilverFox, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9e74a8265eeaa3ac736768b9b286098` |
| SHA-1 | `f8d37bc3c253f6cddfca9a0a8fc7a0c362fead5a` |
| SHA-256 | `57dfed20a3a144546c38f0d382ffc3d1196143413b702cb91819b852a116a604` |
| SHA3-384 | `d4f4c4c57848cd34a2ccd4e174f0af6dcad731f5fc145738a35dec2e2542b1fb17bcaf5f9e4503efedf3646175749d9f` |
| IMPHASH | `1ecbd575388da93033e4250b1498103a` |
| TLSH | `T15A983394F460C017C5A799745580EABCE5E33CF95FA0E957BFE4BE4F32769A08E20206` |
| SSDEEP | `3145728:7AN6+x7IpzULBZy/HfK7xfjq9+C/tneGmulImYpkTQHidEuZNPlKoJZe1DWu6yKF:A6WspzU98/C7xfxC/tneyxYpkcidZNNQ` |
| ICON-DHASH | `f1a4baad4aa2da60` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_57dfed20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57dfed20a3a144546c38f0d382ffc3d1196143413b702cb91819b852a116a604"
    family = "unknown"
    file_name = "HelloGPT_14559_x64.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:10:38"
  condition:
    hash.sha256(0, filesize) == "57dfed20a3a144546c38f0d382ffc3d1196143413b702cb91819b852a116a604"
}
```

### Sample 74: `64c6ee1485a421a4`

| Field | Value |
|---|---|
| SHA-256 | `64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947` |
| Family label | `ConnectWise` |
| File name | `64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:08:04` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9146da5925bd3cdb81cb1c143962ff15` |
| SHA-1 | `b3fe3e5cd20722cbd8b20cd61d7ca63fec2be1d0` |
| SHA-256 | `64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947` |
| SHA3-384 | `74d0aa343fd090d0949dedcb2a504267d24721b53e70f3d43e3d7ccfe99426f7555d8949440e850d84a4c7cfa3a9f665` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T10FD61211B3EA44B5D2BB0A38D8BA92659631BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:aGYfefPOT8f9hapTmKqssjuT8f9haET8f9haZT8f9haZ:aFK9ha1m9ssSK9haEK9haZK9haZ` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_074_64c6ee14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947"
    family = "ConnectWise"
    file_name = "64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:08:04"
  condition:
    hash.sha256(0, filesize) == "64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947"
}
```

### Sample 75: `2edd0aadce7a3ae1`

| Field | Value |
|---|---|
| SHA-256 | `2edd0aadce7a3ae1e22aeb5ca06731b63229b7f718dcced39736adea4f8ee9c0` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-24 02:07:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0bad45a077b89be2cbc5014463e10517` |
| SHA-1 | `67305a4d80ab3f5663b145d27c42461637deaa0c` |
| SHA-256 | `2edd0aadce7a3ae1e22aeb5ca06731b63229b7f718dcced39736adea4f8ee9c0` |
| SHA3-384 | `a5a98d5cc4d1922d06098d6594a5ca8d78ed9aa929d49176ba04944d862337d681f54299dbab55aba3da76670540f60c` |
| TLSH | `T134934C94BC519513CAD526B7FB1E428D372707F8E2EA72039D296F21374B82B0E7B542` |
| TELFHASH | `t196f0f6f2ce4004cd67f995a2d0ce711a5aadb5bb1f9215c2a19c9f8ec543641701962d` |
| SSDEEP | `1536:Z8DTQDmIF/NFkdE/ThiYKy9xF0So1Wm2l3vwwA/vOLXpvBG:Z8DJODMyXFeYFvwxW1M` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_2edd0aad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2edd0aadce7a3ae1e22aeb5ca06731b63229b7f718dcced39736adea4f8ee9c0"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-24 02:07:05"
  condition:
    hash.sha256(0, filesize) == "2edd0aadce7a3ae1e22aeb5ca06731b63229b7f718dcced39736adea4f8ee9c0"
}
```

### Sample 76: `fc7e55f45f9f0cec`

| Field | Value |
|---|---|
| SHA-256 | `fc7e55f45f9f0cec1cda08bb4419bec2563c2e77616d1e5eb44301004152d355` |
| Family label | `unknown` |
| File name | `bd6faeaca8953b4fd0fcafaabfcd00fa38b4041ee9761556c2143b336f1aeab7.zip` |
| File type | `zip` |
| First seen | `2026-12-24 02:06:28` |
| Reporter | `kistensteinabuse` |
| Tags | `exe, http, privesc, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ca905e83f66e33bafd9ad85dc01b3bc` |
| SHA-1 | `e224d6206ee5e6818bf2d4ead3c1e8a572ddec2e` |
| SHA-256 | `fc7e55f45f9f0cec1cda08bb4419bec2563c2e77616d1e5eb44301004152d355` |
| SHA3-384 | `1219154d75135b5042b93912a23c6d9f5f503c44f416e1d18b78144830e5e1a9b15f33f01a22b8830ef6389be89f4b06` |
| TLSH | `T11D329FD617134681F24929B6192570CF1BFAF27DB60547E32446B8787D01F9315E37B0` |
| SSDEEP | `192:UfJ+yak9F6EJ+WQK69qUBeGxDqS5xAuu5lCCfYyW5KaAYNDIUDLWbkasFQ30Zua9:UfJ+yrl969BBeBSDKHCMYyW5KXYNDVLx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_fc7e55f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc7e55f45f9f0cec1cda08bb4419bec2563c2e77616d1e5eb44301004152d355"
    family = "unknown"
    file_name = "bd6faeaca8953b4fd0fcafaabfcd00fa38b4041ee9761556c2143b336f1aeab7.zip"
    file_type = "zip"
    first_seen = "2026-12-24 02:06:28"
  condition:
    hash.sha256(0, filesize) == "fc7e55f45f9f0cec1cda08bb4419bec2563c2e77616d1e5eb44301004152d355"
}
```

### Sample 77: `4c21919984b408b0`

| Field | Value |
|---|---|
| SHA-256 | `4c21919984b408b059513d0bb59c15bc23cdfe367a014611df5c34cac6b7c445` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-24 02:06:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff804221193990f1cac3f266def6998f` |
| SHA-1 | `f243ba3103a4735da326a4f3dfa263380c3d7bfe` |
| SHA-256 | `4c21919984b408b059513d0bb59c15bc23cdfe367a014611df5c34cac6b7c445` |
| SHA3-384 | `aa05be2d8ee929d7a1b0e2eb140f1cd3b66e0faf50b387f7a38af3febd2623c896607a608b79a36d91a8bb468823f7af` |
| TLSH | `T162A35BD6F404DE7DF80AD73B806B4516B234A3A10AC35F3262677867AD361E80977F86` |
| SSDEEP | `1536:WVgEUOZJxiMqSeF9izwggUmR/FpNy68/Uv4Rl3KgPa+1DzLhjPKe0Nh:WVgEJiMPeF9i+7R/FpNyg2K4aOBsh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_4c219199
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c21919984b408b059513d0bb59c15bc23cdfe367a014611df5c34cac6b7c445"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-24 02:06:09"
  condition:
    hash.sha256(0, filesize) == "4c21919984b408b059513d0bb59c15bc23cdfe367a014611df5c34cac6b7c445"
}
```

### Sample 78: `964e50c61549052d`

| Field | Value |
|---|---|
| SHA-256 | `964e50c61549052d1538717e87a847a7e13ad0a1877e7c8ecaf69146ca3be7a3` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-24 02:06:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c869eb119d96767d878a0a5de3757d49` |
| SHA-1 | `e14d654727ca00d4aa4d194c1707fc54fe894425` |
| SHA-256 | `964e50c61549052d1538717e87a847a7e13ad0a1877e7c8ecaf69146ca3be7a3` |
| SHA3-384 | `3b7397ee994fd61af50fd72fbfb7d1ea65cd02e850875393b838df5cced53bd5020d4932354583866726be3acc9a767e` |
| TLSH | `T105936CC5E683E4F5F85209B0203BF7374AB2E53A1155DE47D758ED32EC62A02B60A75C` |
| TELFHASH | `t1064115f91e2a08e5bbd0a903b24e6710ae3dab7b142036e305731634319ec5243bbd7c` |
| SSDEEP | `1536:Svf5yq+pG6iw3eQic4P/oA9a7VWJKY4RC1fSclSYS8:SWGzdQ83oL7VG481qcl9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_964e50c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "964e50c61549052d1538717e87a847a7e13ad0a1877e7c8ecaf69146ca3be7a3"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-24 02:06:06"
  condition:
    hash.sha256(0, filesize) == "964e50c61549052d1538717e87a847a7e13ad0a1877e7c8ecaf69146ca3be7a3"
}
```

### Sample 79: `b97fbf621bda26d9`

| Field | Value |
|---|---|
| SHA-256 | `b97fbf621bda26d99a126764efbb05cda96b2a46ee45ab1bb7656476346e0f39` |
| Family label | `Mirai` |
| File name | `zermpsl` |
| File type | `elf` |
| First seen | `2026-12-24 02:06:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d10e4d6c502d985619024618a8c891fc` |
| SHA-1 | `0e434895692e43f01c0ded10e460d695fa04a6a1` |
| SHA-256 | `b97fbf621bda26d99a126764efbb05cda96b2a46ee45ab1bb7656476346e0f39` |
| SHA3-384 | `44da08c3a8e6bfc54ea6c3dfae4689471481ccf89d82a102e0d13c5601ced1afab39abebb95e7594cb5346e61d568f60` |
| TLSH | `T13FC30706BF600FFBD86FDD3346A80A1A31CC555722E47B767974C918F60B64B4AE38A4` |
| SSDEEP | `1536:oUgQQw3XB700S1KRKioBC8YDi6rCTht7Z1ho+rmgDPejR5AW3p:3Qe5DXRKii3htAHAW3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_b97fbf62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b97fbf621bda26d99a126764efbb05cda96b2a46ee45ab1bb7656476346e0f39"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-24 02:06:04"
  condition:
    hash.sha256(0, filesize) == "b97fbf621bda26d99a126764efbb05cda96b2a46ee45ab1bb7656476346e0f39"
}
```

### Sample 80: `19486c982c152e16`

| Field | Value |
|---|---|
| SHA-256 | `19486c982c152e16892bdd2eb6a35a4f3039d6b347ee23de7ef9d0b6e96ecda7` |
| Family label | `Mirai` |
| File name | `nklx86` |
| File type | `elf` |
| First seen | `2026-12-24 02:03:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40a725f3f9ca51c049bbf0fae279db8e` |
| SHA-1 | `74baad629003239f88472aa7f06d52c1f3eb0806` |
| SHA-256 | `19486c982c152e16892bdd2eb6a35a4f3039d6b347ee23de7ef9d0b6e96ecda7` |
| SHA3-384 | `92f35f95a13c0c64fce96f012ca1b72055a2c2e30ba8cb933bf3d25dfb7cdfae9da2036386e0648fd3bc8257200822ad` |
| TLSH | `T18E839EC5E283E8F9E8520570107BF7374631D53A0164DE57C3A8FE36ECB2A12AA5A75C` |
| TELFHASH | `t1e941c0fa1e7d09e9b7d0e901e10d2f323e2ea67b255033a205f3653432e755182bad39` |
| SSDEEP | `1536:Ds30xVv8VGD3I6md75Yym/eQt5Ouf3V+NpojgshUHoPS3ZDvn:DXSGD46UVYyCeEOOQNpagEUHFZDv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_080_19486c98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19486c982c152e16892bdd2eb6a35a4f3039d6b347ee23de7ef9d0b6e96ecda7"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-24 02:03:08"
  condition:
    hash.sha256(0, filesize) == "19486c982c152e16892bdd2eb6a35a4f3039d6b347ee23de7ef9d0b6e96ecda7"
}
```

### Sample 81: `da61e7438b177b72`

| Field | Value |
|---|---|
| SHA-256 | `da61e7438b177b7264c81ba41bfd1eda62f8674cdba889303d1834f61e02d18f` |
| Family label | `Mirai` |
| File name | `zerppc` |
| File type | `elf` |
| First seen | `2026-12-24 02:03:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b883b8c2908b84cf2b118a298ff2430` |
| SHA-1 | `68fba4002482d0c0ee649c19181fb2e1c9be4c46` |
| SHA-256 | `da61e7438b177b7264c81ba41bfd1eda62f8674cdba889303d1834f61e02d18f` |
| SHA3-384 | `a8222085567c958e2fbac8c5b795baee32949f9f9fe98c7be03cdf66ecb728aa2ed824fe5d241cb057f447ad6ce7138b` |
| TLSH | `T1DE936E01B71C0983E0676EB03E3F67D1D3EDA69021F4A689291EEF499271E3615C6ECD` |
| SSDEEP | `1536:bqC01yHtdTXupuI4V/pnybsZnkxgLhLl0UzG5v1gco78qpbVNVriRvTrsT:b7upm/ksjRl05tbghNQRsT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_da61e743
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da61e7438b177b7264c81ba41bfd1eda62f8674cdba889303d1834f61e02d18f"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-24 02:03:06"
  condition:
    hash.sha256(0, filesize) == "da61e7438b177b7264c81ba41bfd1eda62f8674cdba889303d1834f61e02d18f"
}
```

### Sample 82: `637e72c7c202b4c3`

| Field | Value |
|---|---|
| SHA-256 | `637e72c7c202b4c34480f242b2c0c3a2788b93ef7b57bd9f75476357c5a92cb5` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 02:03:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd15e6457076701fc3dbcfb4200a51d8` |
| SHA-1 | `2a6e19bfa0adc2d92246d2d8936fa6cce50e7a8a` |
| SHA-256 | `637e72c7c202b4c34480f242b2c0c3a2788b93ef7b57bd9f75476357c5a92cb5` |
| SHA3-384 | `a63ff55a00a0eaf18ce27fd68d93f7b8338b18e4717b185af697647056b746308ea0d074fafdd34c58cdaec9dc71773a` |
| TLSH | `T19B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSi:SDjxB4m5n8XlaPWi+d+a4TjxQP48` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_082_637e72c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "637e72c7c202b4c34480f242b2c0c3a2788b93ef7b57bd9f75476357c5a92cb5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:03:03"
  condition:
    hash.sha256(0, filesize) == "637e72c7c202b4c34480f242b2c0c3a2788b93ef7b57bd9f75476357c5a92cb5"
}
```

### Sample 83: `512e0ad008422f1e`

| Field | Value |
|---|---|
| SHA-256 | `512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa` |
| Family label | `MeshAgent` |
| File name | `512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:02:20` |
| Reporter | `Tuxxin` |
| Tags | `exe, MeshAgent` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36965d62533734d955868a5fea06d898` |
| SHA-1 | `44fd4de993b82f7d1d646c9a97a43e556b39db4b` |
| SHA-256 | `512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa` |
| SHA3-384 | `8666cc4bc735ea579c41ea298069e49132e9ae60d56b035703391fd63422e1b99ca5af12ad3f443dd98261fca0097977` |
| IMPHASH | `1beb656f21b9419cba7deef0272fc88b` |
| TLSH | `T16EF57CD2A7A600E8E977F23CC9568517E7F2B81713709BCF25A44A660F236D12B3E741` |
| SSDEEP | `49152:0MSGj9zai9bsddr7AaPcZumeRQyKpzSPQBcnMFvf8AC4Z78bRwlI5fe:hd9AddBcryO3cICgI9e` |
| ICON-DHASH | `989a92d8d8daf2c0` |

#### Technical Assessment

- The sample is tracked as `MeshAgent` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_MeshAgent_083_512e0ad0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa"
    family = "MeshAgent"
    file_name = "512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:02:20"
  condition:
    hash.sha256(0, filesize) == "512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa"
}
```

### Sample 84: `d62f3d7ab107a71c`

| Field | Value |
|---|---|
| SHA-256 | `d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a` |
| Family label | `unknown` |
| File name | `d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:02:13` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d40e6080b1a95befedd2f6db75b28b22` |
| SHA-1 | `d83cc64c9b9b1c27d319a130a2ddc0f297eb04c7` |
| SHA-256 | `d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a` |
| SHA3-384 | `27a856f75a8910e1e8c61a0051e989b5c6e02db8c69f991be031d906c6bafc551e9123373b938d444b12ae097b278ccc` |
| IMPHASH | `88016fcdef7f227c62171d0afad9aae4` |
| TLSH | `T141B5E13FB28B653EE06E5A3A7A72E210583B7A6165124C1697F4C84CCF250712E3F797` |
| SSDEEP | `49152:KuI2hxcbkkFk1Ud9Cr26bTF1gew0rKkYw6pY:K5O/+d9EJ/gewnkYwaY` |
| ICON-DHASH | `f2e962b0703dd9e4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_d62f3d7a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a"
    family = "unknown"
    file_name = "d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:02:13"
  condition:
    hash.sha256(0, filesize) == "d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a"
}
```

### Sample 85: `c0d21e54e03a1dbd`

| Field | Value |
|---|---|
| SHA-256 | `c0d21e54e03a1dbdb989f2704116faadfb52412ea058d0ffa04de5f85af50b96` |
| Family label | `Mirai` |
| File name | `nabmips` |
| File type | `elf` |
| First seen | `2026-12-24 02:01:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e82de61a55810090446bcbcdb638336c` |
| SHA-1 | `77bf646c7dac33a4b43967fd3eb2debea7a829a2` |
| SHA-256 | `c0d21e54e03a1dbdb989f2704116faadfb52412ea058d0ffa04de5f85af50b96` |
| SHA3-384 | `fe964517192478fb79a86a6aa356f5f2935b860f2d0513341b68364c9b5d766dd76d975acabdf5cd1f7c350182e30d66` |
| TLSH | `T17BD3C91E7E218FADF668833147B78F35A79923D623E1D645E2ACD5001E6034E285FF68` |
| TELFHASH | `t169219f1c8d3813f0a7715d9d2aeeff76e55130df4b266d378d10a9adaa6d8429e00c1c` |
| SSDEEP | `1536:q6GSi4iYSitJLXDtmMqxyV//zwdB2iUMZGk+oEnxGimlmvsv/Or1YUx2BTY9S/vP:7vteB2iUXk+dGiV0v/OrwBTl3ht3/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_c0d21e54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0d21e54e03a1dbdb989f2704116faadfb52412ea058d0ffa04de5f85af50b96"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-24 02:01:06"
  condition:
    hash.sha256(0, filesize) == "c0d21e54e03a1dbdb989f2704116faadfb52412ea058d0ffa04de5f85af50b96"
}
```

### Sample 86: `22305db8d7643072`

| Field | Value |
|---|---|
| SHA-256 | `22305db8d76430724f66736468f073236125ccf62572047017eaa6098b9d36e2` |
| Family label | `Mirai` |
| File name | `nabarm6` |
| File type | `elf` |
| First seen | `2026-12-24 02:01:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2f80632a70c64f07c6276ddbf7565b37` |
| SHA-1 | `cc53f661ca52395e0aad6b4f3f82761135a39d77` |
| SHA-256 | `22305db8d76430724f66736468f073236125ccf62572047017eaa6098b9d36e2` |
| SHA3-384 | `fe910efa48d695ca01e0be8a9e08ad901df4798a6fad13ecbb4bea9968b96218778ce7d8da942b4013d70e2b95cbfcea` |
| TLSH | `T18CB34D56BD919B12D5C122BAFE1E518E332317BCE3EE72065E246F20678786B0E7B501` |
| TELFHASH | `t114c01231e71004da43e5701292cdb1028ad8b44a07201cc6d68cab1d83d2b24386f812` |
| SSDEEP | `1536:TAnZMj27GgpKvelDf1Pl3zYSN5lueIRxUfIOFU/tvaKtxwdsSMdiFrBVkE5AYW:4eohpKAf1t3ESfYNxuutvaKAr7kE25` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_22305db8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22305db8d76430724f66736468f073236125ccf62572047017eaa6098b9d36e2"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-24 02:01:03"
  condition:
    hash.sha256(0, filesize) == "22305db8d76430724f66736468f073236125ccf62572047017eaa6098b9d36e2"
}
```

### Sample 87: `cff390f913abe520`

| Field | Value |
|---|---|
| SHA-256 | `cff390f913abe520a3187b7e4f15b18a80ed72dccd1818e7564a04b5414805d1` |
| Family label | `ValleyRAT` |
| File name | `1a2d4ed9e77db1c07b196b442d167166.exe` |
| File type | `exe` |
| First seen | `2026-12-24 02:00:08` |
| Reporter | `abuse_ch` |
| Tags | `exe, RAT, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1a2d4ed9e77db1c07b196b442d167166` |
| SHA-1 | `3db5a71b4706c35fe017c0314f6351a55c9a558c` |
| SHA-256 | `cff390f913abe520a3187b7e4f15b18a80ed72dccd1818e7564a04b5414805d1` |
| SHA3-384 | `2643ffc29734e7a372042a02770bb37122c596e22748ff048c2a1d45735609cbaf0d230b88320847fb37a2c7160a6625` |
| IMPHASH | `435773217cc20d436654ce8d1bb5208a` |
| TLSH | `T1B2D36C4733A410F9D0A78279C9E29A06E77378664735A7CF13A587AA2F137D06D3A331` |
| SSDEEP | `3072:Iz/jtIz5/TZpE5TEaFxhLJ8C+m5FOn+pd/FUoDUEeooU45:Iz/g5/bwTEshLJ8Zm5F8ONUU45` |

#### Technical Assessment

- The sample is tracked as `ValleyRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ValleyRAT_087_cff390f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cff390f913abe520a3187b7e4f15b18a80ed72dccd1818e7564a04b5414805d1"
    family = "ValleyRAT"
    file_name = "1a2d4ed9e77db1c07b196b442d167166.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:00:08"
  condition:
    hash.sha256(0, filesize) == "cff390f913abe520a3187b7e4f15b18a80ed72dccd1818e7564a04b5414805d1"
}
```

### Sample 88: `e02a8e68b1206677`

| Field | Value |
|---|---|
| SHA-256 | `e02a8e68b120667747a721b4acb624a3bcdc2a88c13be68eba313e4f44b2a6fa` |
| Family label | `Mirai` |
| File name | `nklarm6` |
| File type | `elf` |
| First seen | `2026-12-24 01:58:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c415443af96694772766d46799db5128` |
| SHA-1 | `e453522e6555ca54e9974623462ab1407d3b5191` |
| SHA-256 | `e02a8e68b120667747a721b4acb624a3bcdc2a88c13be68eba313e4f44b2a6fa` |
| SHA3-384 | `27c6ec2fd9a86fafb209f135f9a66ffc7670e89d645f4d22a315fbc7096413a4c7ca19bdd86621c70e14d367dfd12b23` |
| TLSH | `T16FA35D5ABD819B12D9C012BBFE1E518E33231BBCE3EE72065D146B24778786B0E7B505` |
| TELFHASH | `t1c1110235cb494adc97cda01cc0ceb12f17ae76e27f7a34525ade164e8d46ce07011117` |
| SSDEEP | `1536:isnEbA4eGVofto4mPxbGVM5Zy5LqL2AgiaoCHzdKXMUDBiYBm1RaSJ5vYs:U64oftJm5ayf2AfaoXm1ASJR/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_e02a8e68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e02a8e68b120667747a721b4acb624a3bcdc2a88c13be68eba313e4f44b2a6fa"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-24 01:58:06"
  condition:
    hash.sha256(0, filesize) == "e02a8e68b120667747a721b4acb624a3bcdc2a88c13be68eba313e4f44b2a6fa"
}
```

### Sample 89: `7182a3eae2a65a9d`

| Field | Value |
|---|---|
| SHA-256 | `7182a3eae2a65a9d8705af543d6ec43b7d2d57f74166a4325f05cdf59f33621d` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-24 01:58:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b632a7a2ac9438143aea99ef39bb0622` |
| SHA-1 | `2b4d15b22bf1afefdda855b3059061a5adeb6df1` |
| SHA-256 | `7182a3eae2a65a9d8705af543d6ec43b7d2d57f74166a4325f05cdf59f33621d` |
| SHA3-384 | `92506f3a7491a5d3ab33c4725fe27d5d3d101a8487f8b5c3c9b1352707fc4cad756e7aeaa7f9a13dd547232c7a4ac733` |
| TLSH | `T134933B84BC919603CAD525B7FB1E428D372717F8D2EA72039D296B2137878170F7B642` |
| TELFHASH | `t10521f3978a0444dde7e0a15991cf711a6dadb17b3f371c42b1dd6e0dc6936d0b019127` |
| SSDEEP | `1536:niPXn5RUsay/+A/eppji4EEic6zJbepJ1Wm2TBssV0hBFD/FVr:nihX+5G9s6FbGJYdssInD3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_7182a3ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7182a3eae2a65a9d8705af543d6ec43b7d2d57f74166a4325f05cdf59f33621d"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-24 01:58:04"
  condition:
    hash.sha256(0, filesize) == "7182a3eae2a65a9d8705af543d6ec43b7d2d57f74166a4325f05cdf59f33621d"
}
```

### Sample 90: `f01ff701b9563289`

| Field | Value |
|---|---|
| SHA-256 | `f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa` |
| Family label | `Mirai` |
| File name | `f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa` |
| File type | `elf` |
| First seen | `2026-12-24 01:56:49` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Mirai, trojan.miraimozi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `45789b8adbadafb1921b87f0a2f33b83` |
| SHA-1 | `3acb479fd3ed0d604648cc9755fa694d53251f84` |
| SHA-256 | `f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa` |
| SHA3-384 | `a836bdb240848f08e965266805ebae3f2e93d403dc2ed2d9b2f2f3a01821a81a455d012769be2f7190b0db9b82307092` |
| TLSH | `T187C3135293230C0BC02578FEBE5AE51A29872E7A24CD409C46F5D77A5FB7098EEB1713` |
| SSDEEP | `1536:XtBTX941eYF8NblpuvnwanQ3zWYq40LZ51g6DobtaeSGPKNkJt6Z2wFZw4Dx1lxK:biMYFJvw6Yh0b1gKobtCGCmCRlrisy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_f01ff701
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa"
    family = "Mirai"
    file_name = "f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa"
    file_type = "elf"
    first_seen = "2026-12-24 01:56:49"
  condition:
    hash.sha256(0, filesize) == "f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa"
}
```

### Sample 91: `b16237476bd1c27b`

| Field | Value |
|---|---|
| SHA-256 | `b16237476bd1c27b447527bb512df4e1751202fa1f2e8c5795ab01be9ab3fbe2` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-24 01:55:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `70fbea84f0eaf05e85a06ff64e06c4d8` |
| SHA-1 | `b328a7f5ae7750761180f71bb839334c5cc62588` |
| SHA-256 | `b16237476bd1c27b447527bb512df4e1751202fa1f2e8c5795ab01be9ab3fbe2` |
| SHA3-384 | `63a56539f88df82cde953cf7ad182d8708d5b4aacb20419e16b514e4d1fd1ea9e76ad11254cf88c11cc7903107127975` |
| TLSH | `T1A0C33B5ABD819B12D5D526BAFE1E118D33231BBCE3FA71029D246B2523CB91B0F7B501` |
| TELFHASH | `t18d31ed7a5f0c0cdcebd4d585c1ce102b59be32666b262861ce6c5f4f9593ce2b229826` |
| SSDEEP | `3072:lUK8ltvaN9Mk90bkiUhhsBua78zasdM/I/C3Li:lUKYQ9Mk90Avy4a78zasdKIki` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_b1623747
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b16237476bd1c27b447527bb512df4e1751202fa1f2e8c5795ab01be9ab3fbe2"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-24 01:55:05"
  condition:
    hash.sha256(0, filesize) == "b16237476bd1c27b447527bb512df4e1751202fa1f2e8c5795ab01be9ab3fbe2"
}
```

### Sample 92: `3eb4e343dc027f55`

| Field | Value |
|---|---|
| SHA-256 | `3eb4e343dc027f55e4754871d91e243ec218e975982adba82c4f0abe3a56e669` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 01:54:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9e8e17d337ad3ac44e1ee4d71470ee0` |
| SHA-1 | `8cf9fbd4c3e257de270de8b45ace09d9ccb5b1be` |
| SHA-256 | `3eb4e343dc027f55e4754871d91e243ec218e975982adba82c4f0abe3a56e669` |
| SHA3-384 | `eae3de14b0f5543ee1b079614788f249451b11ccb0e04703ecb22bd7ea70ab8aec67000fea5a1382154139ef93b07e3b` |
| TLSH | `T18D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS8:SDjxB4m5n8XlaPWi+d+a4TjxQP4u` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_092_3eb4e343
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3eb4e343dc027f55e4754871d91e243ec218e975982adba82c4f0abe3a56e669"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 01:54:09"
  condition:
    hash.sha256(0, filesize) == "3eb4e343dc027f55e4754871d91e243ec218e975982adba82c4f0abe3a56e669"
}
```

### Sample 93: `7b763d1e5de3fadc`

| Field | Value |
|---|---|
| SHA-256 | `7b763d1e5de3fadc39adde1f0dec6be83651ff5eb6a4f5de0eee55698d7a3611` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-24 01:54:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9acf4f2fdcbc9d2a81d1f89305d673f5` |
| SHA-1 | `d547a6dfc4da45a118d64edb775f6f2b6434b892` |
| SHA-256 | `7b763d1e5de3fadc39adde1f0dec6be83651ff5eb6a4f5de0eee55698d7a3611` |
| SHA3-384 | `c46db1a1420b3607350c048fa7883e1fdff1eff1c8d0f0c38ef0ed1dbca4ce4f9ee0ce6877a2a40fcbf983c2c39aada6` |
| TLSH | `T1D6B35C36B97A1D2BC4D0A47711F78331F1F6978520B88A0E3EA20E8DEF5565032577BA` |
| SSDEEP | `1536:Aw6e6XDPWb/6LQfoArl1yylrm/8qqaYhnskU4tMkENW551dhet6z:Aw61Kb/cQVGyl8xGGkENwblz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_7b763d1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b763d1e5de3fadc39adde1f0dec6be83651ff5eb6a4f5de0eee55698d7a3611"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-24 01:54:06"
  condition:
    hash.sha256(0, filesize) == "7b763d1e5de3fadc39adde1f0dec6be83651ff5eb6a4f5de0eee55698d7a3611"
}
```

### Sample 94: `01cf14d8797bb29c`

| Field | Value |
|---|---|
| SHA-256 | `01cf14d8797bb29cdeccfbfb47687f354d70070349d676a58aae61f9273444b1` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-24 01:53:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18bff9cce0bc3c342d922d0f67142dde` |
| SHA-1 | `56de551255b1bc10d38c17e72e1ec7bf1ac48395` |
| SHA-256 | `01cf14d8797bb29cdeccfbfb47687f354d70070349d676a58aae61f9273444b1` |
| SHA3-384 | `7f5baecffb9e09d1bdc33731695e3e5e541f1b60b523b9a95bddaffe9e3a9034018ee56e3cf61490296f175b4b5ea970` |
| TLSH | `T137A36BD6F400DD7DF80AE73B85A70506B234A3A10AC35F3662677867AD361E80977F86` |
| SSDEEP | `1536:pcSskY6jKT+/S468z21dxYHcAgfa5HxBBu+8/gPA1F3eMvy+1TWqUHoyeYmF:p6MtX68z21dxY+i5HxBBuoiekyOlPF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_01cf14d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01cf14d8797bb29cdeccfbfb47687f354d70070349d676a58aae61f9273444b1"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:10"
  condition:
    hash.sha256(0, filesize) == "01cf14d8797bb29cdeccfbfb47687f354d70070349d676a58aae61f9273444b1"
}
```

### Sample 95: `1d3bc8e75f39da10`

| Field | Value |
|---|---|
| SHA-256 | `1d3bc8e75f39da104add39ba8de4d9be2384dbdcbb10901c8e39eae5e71c9cb6` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-24 01:53:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ad09ca418ea9f3392149624af9367aa` |
| SHA-1 | `54da5ec535dc1c5ed10091aa8f4b53b34f545fd6` |
| SHA-256 | `1d3bc8e75f39da104add39ba8de4d9be2384dbdcbb10901c8e39eae5e71c9cb6` |
| SHA3-384 | `b266339038b065205dbbbb73b320ef1e5e114898dc47c8cb0db760c1f58b70f600ca3d39c972cae7a261281040bbffd1` |
| TLSH | `T1CBA36D05B71D0943E1675EF03E3F67D1D3ED959022F0A689291EEB8A9272E3601C6ECD` |
| SSDEEP | `1536:FNo3FJo4k5t9PniYl5/fCxPFLylz4bnhz4YYDLJqpzkxioq8knIi0z:FNo3F65nTqN6UbWXIxounSz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_1d3bc8e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d3bc8e75f39da104add39ba8de4d9be2384dbdcbb10901c8e39eae5e71c9cb6"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:08"
  condition:
    hash.sha256(0, filesize) == "1d3bc8e75f39da104add39ba8de4d9be2384dbdcbb10901c8e39eae5e71c9cb6"
}
```

### Sample 96: `d149e94843ad5a46`

| Field | Value |
|---|---|
| SHA-256 | `d149e94843ad5a46abbf9b75f50007158faa64165e73a55daec2e369286d0368` |
| Family label | `Mirai` |
| File name | `spc` |
| File type | `elf` |
| First seen | `2026-12-24 01:53:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b89a42d19cef4a506db7a18c0560e9cf` |
| SHA-1 | `9a869ea9b4fd0fd6eb332476798a35560639e672` |
| SHA-256 | `d149e94843ad5a46abbf9b75f50007158faa64165e73a55daec2e369286d0368` |
| SHA3-384 | `0f0cdb8035a1c2e97239cb56e435cae86a5b1266ede39c7833af1565aab98fbd6424b0381521c7b7c7ee1c7fed7e50e0` |
| TLSH | `T188B35D36BD7A1D2BC4D0A87611F78331F1F6978520B88A0E3EA20E8DEF5561032577B9` |
| SSDEEP | `1536:Aw6e6XAnh6zEiyoArl1yylrm/8qqaYhnskU4tMkENW551dhet2z:Aw61U6lCGyl8xGGkENwbhz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_d149e948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d149e94843ad5a46abbf9b75f50007158faa64165e73a55daec2e369286d0368"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:05"
  condition:
    hash.sha256(0, filesize) == "d149e94843ad5a46abbf9b75f50007158faa64165e73a55daec2e369286d0368"
}
```

### Sample 97: `351069009eb98252`

| Field | Value |
|---|---|
| SHA-256 | `351069009eb982520e3b9404aa306d5ddc5d08964f4cfca09b8fd177b2ad008a` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-24 01:53:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa01834d296280bdd5f4c2786dffac86` |
| SHA-1 | `0ed0a6d6d5b11673d9a4a542a7227327e31cb06c` |
| SHA-256 | `351069009eb982520e3b9404aa306d5ddc5d08964f4cfca09b8fd177b2ad008a` |
| SHA3-384 | `863edc67aeabd079882f90a10ea522f779b647a4458e5c193d639e5a040460d0ee0041acb4edc711a3c13883eca3b661` |
| TLSH | `T13BA37E05B70D0947E1675EF03E3F67D1D3ED95D022F0A689291EEB8A9272E360186ECD` |
| SSDEEP | `1536:JLquPKOln18jBPniYlpKuxPFLyBz4bnhzoYoPLRqpzkVKoC8knI+we:JquPKO16rzNmUb2bAto2n+e` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_35106900
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "351069009eb982520e3b9404aa306d5ddc5d08964f4cfca09b8fd177b2ad008a"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:03"
  condition:
    hash.sha256(0, filesize) == "351069009eb982520e3b9404aa306d5ddc5d08964f4cfca09b8fd177b2ad008a"
}
```

### Sample 98: `37cc2a08d194d26b`

| Field | Value |
|---|---|
| SHA-256 | `37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235` |
| Family label | `unknown` |
| File name | `37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235` |
| File type | `elf` |
| First seen | `2026-12-24 01:51:42` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, trojan.moziegairtigado` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b94c2b1e06bfa2effca51f6a64d2613` |
| SHA-1 | `8fc4bb1efee97c01f57a07dcd932ae7b74917a58` |
| SHA-256 | `37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235` |
| SHA3-384 | `ef7a08a9e96449fe0a5ef913bc1ec7604f9e273d946c819d8dd4bd8892293cb85b42d09812df0366e4c3eb2e7d931662` |
| TLSH | `T1664302A43A03088EC87738BAB88BD2572DC72F29745F445811B5D2AA6EF311CE9F9315` |
| SSDEEP | `768:TDoQtBTX941eYFDgNbl5PatCbYUmQAvv/wY24kDpg4AubAvQ3kuHYh87/q4j34w:XtBTX941eYF8NblpuvnwanQ3zWYq40w` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_37cc2a08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
    family = "unknown"
    file_name = "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
    file_type = "elf"
    first_seen = "2026-12-24 01:51:42"
  condition:
    hash.sha256(0, filesize) == "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
}
```

### Sample 99: `2f69305b87f27c93`

| Field | Value |
|---|---|
| SHA-256 | `2f69305b87f27c93db3b31e2a1483f97c2191aeba2f9ca26654d07d16d5172f8` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-24 01:50:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96d4de358e89c74fdfde6c3e5766e4a1` |
| SHA-1 | `53710e75982173b4d3afcd561b35b2cdec438a08` |
| SHA-256 | `2f69305b87f27c93db3b31e2a1483f97c2191aeba2f9ca26654d07d16d5172f8` |
| SHA3-384 | `7dfd878d1459d4749b3c845e50c3c59a20bdcebff62c7d6a89c7372b7d5aef24d653710f8bb1a1022e724c9fea8129bf` |
| TLSH | `T1E4A32A95BC519612CAD526B7FB1E428D372703F8D3EA72039D296F60238B85B0F7B542` |
| SSDEEP | `1536:b6nVCk68/L/EkZsfATmP0BruKkTu9ai2Cpp6D11Wm21Bs/pNYwvfDhljC:b6nW+380hnkTuQi/p0D1YDs/EGfDG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_2f69305b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f69305b87f27c93db3b31e2a1483f97c2191aeba2f9ca26654d07d16d5172f8"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-24 01:50:13"
  condition:
    hash.sha256(0, filesize) == "2f69305b87f27c93db3b31e2a1483f97c2191aeba2f9ca26654d07d16d5172f8"
}
```

### Sample 100: `df1c3f9740f5ef9f`

| Field | Value |
|---|---|
| SHA-256 | `df1c3f9740f5ef9f2d8916916cb64b3cd7374ac555f42dc7afa203e0428db240` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-24 01:50:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c91a48b112a3ea10cda2f9eb93cc37c4` |
| SHA-1 | `35de296d0ae6f6a54aabae02d2b34825f20996ec` |
| SHA-256 | `df1c3f9740f5ef9f2d8916916cb64b3cd7374ac555f42dc7afa203e0428db240` |
| SHA3-384 | `3a0f7c40a042f04a1d715e68f5d70b644b29d479e63cceb5bdc5b07d25280de247dcc54b35a0c0d4dfa6dbe4743c3caf` |
| TLSH | `T16B155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8MplC:qmShf4OTjMgXSJhBXEsVrmz9MOup1Kh5` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_100_df1c3f97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df1c3f9740f5ef9f2d8916916cb64b3cd7374ac555f42dc7afa203e0428db240"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 01:50:10"
  condition:
    hash.sha256(0, filesize) == "df1c3f9740f5ef9f2d8916916cb64b3cd7374ac555f42dc7afa203e0428db240"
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
 * Generated: 2026-12-24T06:22:12.007229+00:00
 */

rule MalwareBazaar_unknown_001_de27028a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2"
    family = "unknown"
    file_name = "de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2"
    file_type = "elf"
    first_seen = "2026-12-24 06:15:32"
  condition:
    hash.sha256(0, filesize) == "de27028a22abda4488350ef0d812d20cf3ffff9f66b954ccf56ba0be454610c2"
}

rule MalwareBazaar_unknown_002_69791f8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69791f8bc56f12beab3a4d1d32de6420b6f1fc7e4d6361316702c5a58744a0a8"
    family = "unknown"
    file_name = "executor.exe"
    file_type = "exe"
    first_seen = "2026-12-24 06:15:21"
  condition:
    hash.sha256(0, filesize) == "69791f8bc56f12beab3a4d1d32de6420b6f1fc7e4d6361316702c5a58744a0a8"
}

rule MalwareBazaar_unknown_003_0ab5cd58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ab5cd5818b4593aa77f03d2dd87c11664ecd557be45556aaa9be9182fea11bc"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2026-12-24 05:52:35"
  condition:
    hash.sha256(0, filesize) == "0ab5cd5818b4593aa77f03d2dd87c11664ecd557be45556aaa9be9182fea11bc"
}

rule MalwareBazaar_unknown_004_bb9d03e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9d03e12a8f3a2908d897fbbc9a439e671325d338e06eb12b08458b4fefe0af"
    family = "unknown"
    file_name = "macho_bb9d03e12a8f.bin"
    file_type = "macho"
    first_seen = "2026-12-24 05:30:20"
  condition:
    hash.sha256(0, filesize) == "bb9d03e12a8f3a2908d897fbbc9a439e671325d338e06eb12b08458b4fefe0af"
}

rule MalwareBazaar_unknown_005_74853f12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74853f1281f51eeb76652549b995d6e1075f73ed4e90ab02cf5582db1fdfa330"
    family = "unknown"
    file_name = "macho_74853f1281f5.bin"
    file_type = "macho"
    first_seen = "2026-12-24 05:29:30"
  condition:
    hash.sha256(0, filesize) == "74853f1281f51eeb76652549b995d6e1075f73ed4e90ab02cf5582db1fdfa330"
}

rule MalwareBazaar_unknown_006_41090d0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233"
    family = "unknown"
    file_name = "41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233"
    file_type = "elf"
    first_seen = "2026-12-24 05:28:26"
  condition:
    hash.sha256(0, filesize) == "41090d0f6fa04861c993a6a1dc789198c3af856fc041bce3f698ccbdc6932233"
}

rule MalwareBazaar_CoinMiner_007_587ad528
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "587ad528c6b73efc085849a0890d72fbafdfc0e7b8bbe38283af075f587ae494"
    family = "CoinMiner"
    file_name = "Bооtsехеc64.exe"
    file_type = "exe"
    first_seen = "2026-12-24 05:25:18"
  condition:
    hash.sha256(0, filesize) == "587ad528c6b73efc085849a0890d72fbafdfc0e7b8bbe38283af075f587ae494"
}

rule MalwareBazaar_Snowlight_008_130148fa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "130148fa870c2387c9810714009622accd504167e46bacf2d6c6caa7ea89a994"
    family = "Snowlight"
    file_name = "130148fa870c2387.bin"
    file_type = "elf"
    first_seen = "2026-12-24 05:24:08"
  condition:
    hash.sha256(0, filesize) == "130148fa870c2387c9810714009622accd504167e46bacf2d6c6caa7ea89a994"
}

rule MalwareBazaar_Mirai_009_28b64794
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b"
    family = "Mirai"
    file_name = "Owari.x86"
    file_type = "elf"
    first_seen = "2026-12-24 05:03:03"
  condition:
    hash.sha256(0, filesize) == "28b64794b578ebdbc202e6f2f857f6183b6f3ea368a49e9b97b7b0af44a7370b"
}

rule MalwareBazaar_unknown_010_400800c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4"
    family = "unknown"
    file_name = "400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4"
    file_type = "elf"
    first_seen = "2026-12-24 05:00:10"
  condition:
    hash.sha256(0, filesize) == "400800c1b529890db18f65f0eb5452c08bcfa86e22a056e33978f2c130d118d4"
}

rule MalwareBazaar_unknown_011_4c739908
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257"
    family = "unknown"
    file_name = "4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257.exe"
    file_type = "exe"
    first_seen = "2026-12-24 04:53:37"
  condition:
    hash.sha256(0, filesize) == "4c739908cd1e06a9b6e314664755f93a988a6db360bcd6c2966e38afeaf5e257"
}

rule MalwareBazaar_SNOWLIGHT_012_16a98101
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a"
    family = "SNOWLIGHT"
    file_name = "16a9810176ebfb10.bin"
    file_type = "macho"
    first_seen = "2026-12-24 04:25:21"
  condition:
    hash.sha256(0, filesize) == "16a9810176ebfb10a4e7b1f8c78b5293bc9940dae491384cc19cb93574660d6a"
}

rule MalwareBazaar_SNOWLIGHT_013_418923f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179"
    family = "SNOWLIGHT"
    file_name = "418923f0bf544e89.bin"
    file_type = "macho"
    first_seen = "2026-12-24 04:25:12"
  condition:
    hash.sha256(0, filesize) == "418923f0bf544e89c97ae2e310aa74a9cdc82c096a25d71242da544d6bf97179"
}

rule MalwareBazaar_SNOWLIGHT_014_1e492b2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e492b2eb5f0aab96c02f6acecd91804a39b7ad47ac7b57ca981f28c7961b5ba"
    family = "SNOWLIGHT"
    file_name = "1e492b2eb5f0aab9.bin"
    file_type = "macho"
    first_seen = "2026-12-24 04:25:04"
  condition:
    hash.sha256(0, filesize) == "1e492b2eb5f0aab96c02f6acecd91804a39b7ad47ac7b57ca981f28c7961b5ba"
}

rule MalwareBazaar_Mirai_015_dcfd9ba4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307"
    family = "Mirai"
    file_name = "kworkerd-writeback"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:37"
  condition:
    hash.sha256(0, filesize) == "dcfd9ba406922b9e976c255673a9095657d78dd04ef5b4e8efcbab4006a4a307"
}

rule MalwareBazaar_unknown_016_9fe9bbfd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fe9bbfd8602f417d56ff37f00238340e9597d814db040e2478f304d5bd1db12"
    family = "unknown"
    file_name = "kworkerd-cgroup"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:26"
  condition:
    hash.sha256(0, filesize) == "9fe9bbfd8602f417d56ff37f00238340e9597d814db040e2478f304d5bd1db12"
}

rule MalwareBazaar_Mirai_017_483a4253
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec"
    family = "Mirai"
    file_name = "kworkerd-irq"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:16"
  condition:
    hash.sha256(0, filesize) == "483a425304695f8a5156dbd3a4d90dc1c0a99320ddf097fe293d4e6e7da347ec"
}

rule MalwareBazaar_Gafgyt_018_eaafefb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560"
    family = "Gafgyt"
    file_name = "kworkerd"
    file_type = "elf"
    first_seen = "2026-12-24 04:22:05"
  condition:
    hash.sha256(0, filesize) == "eaafefb5755a9cf652ece1fea4835279b7125745cc4336abd51af68ee5587560"
}

rule MalwareBazaar_Mirai_019_9dd250db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb"
    family = "Mirai"
    file_name = "f5_update_bcn"
    file_type = "elf"
    first_seen = "2026-12-24 04:21:46"
  condition:
    hash.sha256(0, filesize) == "9dd250dbb73c5b3841b6080cb3b3fa6c381292a70c8dcb3a0f5a911eb910fbcb"
}

rule MalwareBazaar_unknown_020_1124fd54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943"
    family = "unknown"
    file_name = "VMware.exe"
    file_type = "exe"
    first_seen = "2026-12-24 04:21:34"
  condition:
    hash.sha256(0, filesize) == "1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943"
}

rule MalwareBazaar_unknown_021_e76146a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664"
    family = "unknown"
    file_name = "honeypot-sample-e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664"
    file_type = "sh"
    first_seen = "2026-12-24 04:04:00"
  condition:
    hash.sha256(0, filesize) == "e76146a81e1df5f71afb792c4cdbb743f7a7d970a050e31ba30329f46b6c4664"
}

rule MalwareBazaar_Mirai_022_1290685b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed"
    family = "Mirai"
    file_name = "honeypot-sample-1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed"
    file_type = "elf"
    first_seen = "2026-12-24 03:48:09"
  condition:
    hash.sha256(0, filesize) == "1290685ba93fe02654496f3008000f212dfa8bc3fcff3aa73442317aff35aaed"
}

rule MalwareBazaar_unknown_023_d5af5f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5af5f53d1cb721bda1fbfe72a8961f4430e83b9cbe83ea1dc8f997325d730b9"
    family = "unknown"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-24 03:47:07"
  condition:
    hash.sha256(0, filesize) == "d5af5f53d1cb721bda1fbfe72a8961f4430e83b9cbe83ea1dc8f997325d730b9"
}

rule MalwareBazaar_unknown_024_91c49371
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91c49371471a0f74f6d06b19b7c54fc8e0be03c46ac19a196287232655a6a98d"
    family = "unknown"
    file_name = "bot_linux_armv7"
    file_type = "elf"
    first_seen = "2026-12-24 03:47:04"
  condition:
    hash.sha256(0, filesize) == "91c49371471a0f74f6d06b19b7c54fc8e0be03c46ac19a196287232655a6a98d"
}

rule MalwareBazaar_Mirai_025_ce3fff89
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0"
    family = "Mirai"
    file_name = "honeypot-sample-ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0"
    file_type = "sh"
    first_seen = "2026-12-24 03:44:38"
  condition:
    hash.sha256(0, filesize) == "ce3fff897f8caebe3f09a03791badb820b4d61bf5d15bd14853274e370e94af0"
}

rule MalwareBazaar_Mirai_026_b2bcd3c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a"
    family = "Mirai"
    file_name = "b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a"
    file_type = "elf"
    first_seen = "2026-12-24 03:21:41"
  condition:
    hash.sha256(0, filesize) == "b2bcd3c8c9c70447d5681cf76b699628e31a948dfc6355e764c34b87875e327a"
}

rule MalwareBazaar_Mirai_027_62fdfa0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38"
    family = "Mirai"
    file_name = "62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38"
    file_type = "elf"
    first_seen = "2026-12-24 03:02:19"
  condition:
    hash.sha256(0, filesize) == "62fdfa0b71ef9d5c405ba99e9ab79344d1c564d37274378c828634b096f7ea38"
}

rule MalwareBazaar_Mirai_028_85c76206
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22"
    family = "Mirai"
    file_name = "85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:58:21"
  condition:
    hash.sha256(0, filesize) == "85c762062aef5afd5b002af68133c5c5a1c6f1437b6c60e5a001997188676f22"
}

rule MalwareBazaar_unknown_029_4434e366
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57"
    family = "unknown"
    file_name = "4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:56:49"
  condition:
    hash.sha256(0, filesize) == "4434e36687095a6c5d7b472279ff5eeaa5e0831f88846d64380f8e586cb5ca57"
}

rule MalwareBazaar_unknown_030_29d0c7ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623"
    family = "unknown"
    file_name = "29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:56:42"
  condition:
    hash.sha256(0, filesize) == "29d0c7ca0f2853baa6445f15c9d5f783d3ad7954b368fcedfea317f6f16b0623"
}

rule MalwareBazaar_Snowlight_031_44352218
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e"
    family = "Snowlight"
    file_name = "44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:56:37"
  condition:
    hash.sha256(0, filesize) == "44352218ef38038b1b85a81d19629d752a3cd53f46cb364706752415d3f5820e"
}

rule MalwareBazaar_SNOWLIGHT_032_219c34aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7"
    family = "SNOWLIGHT"
    file_name = "219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7.bin"
    file_type = "macho"
    first_seen = "2026-12-24 02:54:22"
  condition:
    hash.sha256(0, filesize) == "219c34aa95c7e385a866ebdcc85604f55b49a26bd57a6ef942664b79556be7d7"
}

rule MalwareBazaar_unknown_033_1671bf7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a"
    family = "unknown"
    file_name = "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:53:29"
  condition:
    hash.sha256(0, filesize) == "1671bf7be8bd4a4b6d508856e2ed3f7a954e48fe46eacb420270ca089e48e65a"
}

rule MalwareBazaar_unknown_034_64937b14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c"
    family = "unknown"
    file_name = "64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:53:24"
  condition:
    hash.sha256(0, filesize) == "64937b14617f87425fe44f3bf61d6ba1274bfde7b19d4521059270f730fc1d1c"
}

rule MalwareBazaar_unknown_035_b6055ab1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1"
    family = "unknown"
    file_name = "b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:53:18"
  condition:
    hash.sha256(0, filesize) == "b6055ab1962a6ab93260c95c1dbe395adabbc5283ae53dbbcd2f7f7537d6d3c1"
}

rule MalwareBazaar_unknown_036_d6c99209
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba"
    family = "unknown"
    file_name = "d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:51:43"
  condition:
    hash.sha256(0, filesize) == "d6c99209df165e94bd51479f310fe2fd79133a89c5a8d4b1a080b43e85d9a9ba"
}

rule MalwareBazaar_unknown_037_d7367a45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a"
    family = "unknown"
    file_name = "d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:51:37"
  condition:
    hash.sha256(0, filesize) == "d7367a4555057cb9c19411b0926ca7702c9271eee4532fd0d5ed8104e220859a"
}

rule MalwareBazaar_Snowlight_038_2e495cd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4"
    family = "Snowlight"
    file_name = "2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4.elf"
    file_type = "elf"
    first_seen = "2026-12-24 02:49:15"
  condition:
    hash.sha256(0, filesize) == "2e495cd2fc62d3c39840cbdef19bf12d506fea95f007e4fbc75186df6fd8ddd4"
}

rule MalwareBazaar_unknown_039_3d886b9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee"
    family = "unknown"
    file_name = "3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:48:27"
  condition:
    hash.sha256(0, filesize) == "3d886b9e19e9d190ca95a3633cfd1c037fdc2d1619ca3e0921d52ab5d69750ee"
}

rule MalwareBazaar_OverlordRAT_040_1a20364b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae"
    family = "OverlordRAT"
    file_name = "1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:48:19"
  condition:
    hash.sha256(0, filesize) == "1a20364b8e116cbea9078fbd82647a2c1ebf4813a186f8046510afe27138cfae"
}

rule MalwareBazaar_unknown_041_4f79369b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a"
    family = "unknown"
    file_name = "4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:48:13"
  condition:
    hash.sha256(0, filesize) == "4f79369b4202b27705ea7d7ea1899c0555c9e7719ffa4d562f151ca7d113d07a"
}

rule MalwareBazaar_unknown_042_bb9068d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9068d126b4a73d92bd8e5bc2ccba4a8ca4ad912778d7134cca8a767d9d43a6"
    family = "unknown"
    file_name = "myc2-agent-linux-mipsle-softfloat"
    file_type = "elf"
    first_seen = "2026-12-24 02:47:06"
  condition:
    hash.sha256(0, filesize) == "bb9068d126b4a73d92bd8e5bc2ccba4a8ca4ad912778d7134cca8a767d9d43a6"
}

rule MalwareBazaar_unknown_043_9a2c792c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a2c792c964275f9046a0ad2e29ea6c98a6da71602b04ab625f47c222f113f52"
    family = "unknown"
    file_name = "macho_9a2c792c9642.bin"
    file_type = "macho"
    first_seen = "2026-12-24 02:46:26"
  condition:
    hash.sha256(0, filesize) == "9a2c792c964275f9046a0ad2e29ea6c98a6da71602b04ab625f47c222f113f52"
}

rule MalwareBazaar_unknown_044_fc81701b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc81701b391480275210def8123bc75e3750df1438f5fe5f6fd587f87a253fe1"
    family = "unknown"
    file_name = "myc2-agent-linux-ppc64"
    file_type = "elf"
    first_seen = "2026-12-24 02:46:10"
  condition:
    hash.sha256(0, filesize) == "fc81701b391480275210def8123bc75e3750df1438f5fe5f6fd587f87a253fe1"
}

rule MalwareBazaar_unknown_045_281c4c72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "281c4c72f2e87e86847c2cb8a54bc5c6fa4e64b10bfd1c62d7522a12813bf399"
    family = "unknown"
    file_name = "vczhiq"
    file_type = "elf"
    first_seen = "2026-12-24 02:46:06"
  condition:
    hash.sha256(0, filesize) == "281c4c72f2e87e86847c2cb8a54bc5c6fa4e64b10bfd1c62d7522a12813bf399"
}

rule MalwareBazaar_unknown_046_3f87939a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18"
    family = "unknown"
    file_name = "myc2-agent-linux-386"
    file_type = "elf"
    first_seen = "2026-12-24 02:46:04"
  condition:
    hash.sha256(0, filesize) == "3f87939a30bbe77f2a0b721299ff362238ece48409d1daf0b63b1b306a996b18"
}

rule MalwareBazaar_MeshAgent_047_6fa8ad40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5"
    family = "MeshAgent"
    file_name = "6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:44:20"
  condition:
    hash.sha256(0, filesize) == "6fa8ad40489a6b82aa944a50c4f9645c725d29222f654d720cf1dc83eaa8f5b5"
}

rule MalwareBazaar_ConnectWise_048_afa66ab2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511"
    family = "ConnectWise"
    file_name = "afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511.msi"
    file_type = "msi"
    first_seen = "2026-12-24 02:44:13"
  condition:
    hash.sha256(0, filesize) == "afa66ab282cec08c2d13854799f9041f5eeacf56e3dc4f7bdc128b386dc3c511"
}

rule MalwareBazaar_unknown_049_ac6aa4c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053"
    family = "unknown"
    file_name = "ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053"
    file_type = "sh"
    first_seen = "2026-12-24 02:42:53"
  condition:
    hash.sha256(0, filesize) == "ac6aa4c158136c793587468c130fe1b5948ac776490c367d85acb85526923053"
}

rule MalwareBazaar_unknown_050_b0226606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93"
    family = "unknown"
    file_name = "b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93"
    file_type = "elf"
    first_seen = "2026-12-24 02:42:49"
  condition:
    hash.sha256(0, filesize) == "b02266069307ed2c6adf3256f9426bd66ec4d42c37673a67315631d5b4a10e93"
}

rule MalwareBazaar_Prometei_051_4f69a9b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f69a9b23deac98f5455d53a7b274a231510861255442486526177879e66f5dd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:41:03"
  condition:
    hash.sha256(0, filesize) == "4f69a9b23deac98f5455d53a7b274a231510861255442486526177879e66f5dd"
}

rule MalwareBazaar_unknown_052_56be0cbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038"
    family = "unknown"
    file_name = "56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:39:05"
  condition:
    hash.sha256(0, filesize) == "56be0cbcc85ed3722a19f12ef9176105124f1d365640ba92f592c1b30a112038"
}

rule MalwareBazaar_ConnectWise_053_94c0d077
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10"
    family = "ConnectWise"
    file_name = "94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10.msi"
    file_type = "msi"
    first_seen = "2026-12-24 02:38:01"
  condition:
    hash.sha256(0, filesize) == "94c0d0774310d60d34e4bc920d6b4e08a538f983151f5643250aa218e01a2f10"
}

rule MalwareBazaar_unknown_054_0050ac82
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05"
    family = "unknown"
    file_name = "0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05"
    file_type = "sh"
    first_seen = "2026-12-24 02:36:54"
  condition:
    hash.sha256(0, filesize) == "0050ac82872230981c45389daaf3ba804b0bbf2193caeab88d8feca01ec13f05"
}

rule MalwareBazaar_ConnectWise_055_5015f748
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3"
    family = "ConnectWise"
    file_name = "5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:36:30"
  condition:
    hash.sha256(0, filesize) == "5015f7486f6b7b66f29849d451a3b92af3dceddc33ed7290759ae9e6efafcdb3"
}

rule MalwareBazaar_unknown_056_b6360512
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b"
    family = "unknown"
    file_name = "b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:36:19"
  condition:
    hash.sha256(0, filesize) == "b63605120456cffb2450a5fde8adb3c108bdd6a93b9b687d90b1b77a999ae66b"
}

rule MalwareBazaar_Mirai_057_d39dc449
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d39dc449c00c58f231ab22757f67ae79849d1a3cd37f5bb34e56c3e2bac41c60"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-24 02:36:03"
  condition:
    hash.sha256(0, filesize) == "d39dc449c00c58f231ab22757f67ae79849d1a3cd37f5bb34e56c3e2bac41c60"
}

rule MalwareBazaar_unknown_058_69b66b8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9"
    family = "unknown"
    file_name = "69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9.sh"
    file_type = "sh"
    first_seen = "2026-12-24 02:34:07"
  condition:
    hash.sha256(0, filesize) == "69b66b8a05821a87638ecb65ed78a118db138213e1b61261b5b79746b3050bf9"
}

rule MalwareBazaar_Prometei_059_607e4d6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "607e4d6a846e6dd4baf2dba40ba7d48669c23532b3a4520eb2f4e0e6185d2bf6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:34:04"
  condition:
    hash.sha256(0, filesize) == "607e4d6a846e6dd4baf2dba40ba7d48669c23532b3a4520eb2f4e0e6185d2bf6"
}

rule MalwareBazaar_ConnectWise_060_8122048e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217"
    family = "ConnectWise"
    file_name = "8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:32:05"
  condition:
    hash.sha256(0, filesize) == "8122048e3afa25f7312679387798f4389f124f5133d81a83f187f13c847cf217"
}

rule MalwareBazaar_njrat_061_f23e199b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f"
    family = "njrat"
    file_name = "1b39c6b97178cf796864c5dcd544eaaa.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:30:11"
  condition:
    hash.sha256(0, filesize) == "f23e199be65ecc67870f9ee8cb769f338c902a8d988901cd6dcb54a1b51a6c7f"
}

rule MalwareBazaar_unknown_062_7f77d7e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34"
    family = "unknown"
    file_name = "7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:27:39"
  condition:
    hash.sha256(0, filesize) == "7f77d7e5404bfb834dad450b6511b5ca8ead948f9bb0494f2f447bb75ffcab34"
}

rule MalwareBazaar_WannaCry_063_20985aba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807"
    family = "WannaCry"
    file_name = "51fea7ff63e2b854df38ca14ddfec429"
    file_type = "dll"
    first_seen = "2026-12-24 02:24:34"
  condition:
    hash.sha256(0, filesize) == "20985abae08885a7ec5ceb840b1b01ab8df99d14f3d6b14ac5d4bac86f628807"
}

rule MalwareBazaar_Prometei_064_7b3eed3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b3eed3a7ad44adb3f1cee7133b175bad0cf7126d19d231df96922dd0bc658d9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:24:04"
  condition:
    hash.sha256(0, filesize) == "7b3eed3a7ad44adb3f1cee7133b175bad0cf7126d19d231df96922dd0bc658d9"
}

rule MalwareBazaar_unknown_065_f53505db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7"
    family = "unknown"
    file_name = "f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:23:31"
  condition:
    hash.sha256(0, filesize) == "f53505dba37758af6869f5c3f8c82b17cde57b59d6cc51d0023c8dfd7bb628c7"
}

rule MalwareBazaar_Prometei_066_8909c7c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:23:04"
  condition:
    hash.sha256(0, filesize) == "8909c7c1eedd44bff5419f29ba305487e6129199b2c0fbb8a8f6be12cca89d38"
}

rule MalwareBazaar_Mirai_067_cfe26e31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfe26e317bfd8ce4ba0d3f70bd341caf0cd8b48c48cfac939c2a91f697b00980"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-24 02:20:04"
  condition:
    hash.sha256(0, filesize) == "cfe26e317bfd8ce4ba0d3f70bd341caf0cd8b48c48cfac939c2a91f697b00980"
}

rule MalwareBazaar_Prometei_068_e672c2ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e672c2ac27d6640888fe6ab31614d5ab57c1c08e5d01a8fd558e5331569e8567"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:19:04"
  condition:
    hash.sha256(0, filesize) == "e672c2ac27d6640888fe6ab31614d5ab57c1c08e5d01a8fd558e5331569e8567"
}

rule MalwareBazaar_Prometei_069_b7c58030
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7c58030c8048344a7348c88ac23821732c1034b04ead3d668af5dacf6889fba"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:18:03"
  condition:
    hash.sha256(0, filesize) == "b7c58030c8048344a7348c88ac23821732c1034b04ead3d668af5dacf6889fba"
}

rule MalwareBazaar_unknown_070_258d38f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "258d38f5122df44ad76b7fda96706320c42b523e1b1950c9755eb7a5600e0f74"
    family = "unknown"
    file_name = "winx64-Setup-HLelo-GPT_x188.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:17:40"
  condition:
    hash.sha256(0, filesize) == "258d38f5122df44ad76b7fda96706320c42b523e1b1950c9755eb7a5600e0f74"
}

rule MalwareBazaar_Mirai_071_38450905
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "384509054281a58cff91935d642832d6a914ebce0cbdb1bd1ae1094844df37c5"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-24 02:15:04"
  condition:
    hash.sha256(0, filesize) == "384509054281a58cff91935d642832d6a914ebce0cbdb1bd1ae1094844df37c5"
}

rule MalwareBazaar_unknown_072_6245dcda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6245dcdaca672c19ce72f63a88d2c97a9b7b087046e9fbfc7eea15edbddb3235"
    family = "unknown"
    file_name = "Hello-GPTwin6.4.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:13:56"
  condition:
    hash.sha256(0, filesize) == "6245dcdaca672c19ce72f63a88d2c97a9b7b087046e9fbfc7eea15edbddb3235"
}

rule MalwareBazaar_unknown_073_57dfed20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57dfed20a3a144546c38f0d382ffc3d1196143413b702cb91819b852a116a604"
    family = "unknown"
    file_name = "HelloGPT_14559_x64.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:10:38"
  condition:
    hash.sha256(0, filesize) == "57dfed20a3a144546c38f0d382ffc3d1196143413b702cb91819b852a116a604"
}

rule MalwareBazaar_ConnectWise_074_64c6ee14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947"
    family = "ConnectWise"
    file_name = "64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:08:04"
  condition:
    hash.sha256(0, filesize) == "64c6ee1485a421a461ca429aeb1c85f1ffc3e0b1d90fb851d40e233e71c4c947"
}

rule MalwareBazaar_Mirai_075_2edd0aad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2edd0aadce7a3ae1e22aeb5ca06731b63229b7f718dcced39736adea4f8ee9c0"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-24 02:07:05"
  condition:
    hash.sha256(0, filesize) == "2edd0aadce7a3ae1e22aeb5ca06731b63229b7f718dcced39736adea4f8ee9c0"
}

rule MalwareBazaar_unknown_076_fc7e55f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc7e55f45f9f0cec1cda08bb4419bec2563c2e77616d1e5eb44301004152d355"
    family = "unknown"
    file_name = "bd6faeaca8953b4fd0fcafaabfcd00fa38b4041ee9761556c2143b336f1aeab7.zip"
    file_type = "zip"
    first_seen = "2026-12-24 02:06:28"
  condition:
    hash.sha256(0, filesize) == "fc7e55f45f9f0cec1cda08bb4419bec2563c2e77616d1e5eb44301004152d355"
}

rule MalwareBazaar_Mirai_077_4c219199
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c21919984b408b059513d0bb59c15bc23cdfe367a014611df5c34cac6b7c445"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-24 02:06:09"
  condition:
    hash.sha256(0, filesize) == "4c21919984b408b059513d0bb59c15bc23cdfe367a014611df5c34cac6b7c445"
}

rule MalwareBazaar_Mirai_078_964e50c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "964e50c61549052d1538717e87a847a7e13ad0a1877e7c8ecaf69146ca3be7a3"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-24 02:06:06"
  condition:
    hash.sha256(0, filesize) == "964e50c61549052d1538717e87a847a7e13ad0a1877e7c8ecaf69146ca3be7a3"
}

rule MalwareBazaar_Mirai_079_b97fbf62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b97fbf621bda26d99a126764efbb05cda96b2a46ee45ab1bb7656476346e0f39"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-24 02:06:04"
  condition:
    hash.sha256(0, filesize) == "b97fbf621bda26d99a126764efbb05cda96b2a46ee45ab1bb7656476346e0f39"
}

rule MalwareBazaar_Mirai_080_19486c98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19486c982c152e16892bdd2eb6a35a4f3039d6b347ee23de7ef9d0b6e96ecda7"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-24 02:03:08"
  condition:
    hash.sha256(0, filesize) == "19486c982c152e16892bdd2eb6a35a4f3039d6b347ee23de7ef9d0b6e96ecda7"
}

rule MalwareBazaar_Mirai_081_da61e743
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da61e7438b177b7264c81ba41bfd1eda62f8674cdba889303d1834f61e02d18f"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-24 02:03:06"
  condition:
    hash.sha256(0, filesize) == "da61e7438b177b7264c81ba41bfd1eda62f8674cdba889303d1834f61e02d18f"
}

rule MalwareBazaar_Prometei_082_637e72c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "637e72c7c202b4c34480f242b2c0c3a2788b93ef7b57bd9f75476357c5a92cb5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 02:03:03"
  condition:
    hash.sha256(0, filesize) == "637e72c7c202b4c34480f242b2c0c3a2788b93ef7b57bd9f75476357c5a92cb5"
}

rule MalwareBazaar_MeshAgent_083_512e0ad0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa"
    family = "MeshAgent"
    file_name = "512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:02:20"
  condition:
    hash.sha256(0, filesize) == "512e0ad008422f1ed00685eb54e9bba819d74d5c009ce54508515f1986be22fa"
}

rule MalwareBazaar_unknown_084_d62f3d7a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a"
    family = "unknown"
    file_name = "d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:02:13"
  condition:
    hash.sha256(0, filesize) == "d62f3d7ab107a71cdc2c0a2a32effe63d8775d2288889a12c0ae457146a84c4a"
}

rule MalwareBazaar_Mirai_085_c0d21e54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0d21e54e03a1dbdb989f2704116faadfb52412ea058d0ffa04de5f85af50b96"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-24 02:01:06"
  condition:
    hash.sha256(0, filesize) == "c0d21e54e03a1dbdb989f2704116faadfb52412ea058d0ffa04de5f85af50b96"
}

rule MalwareBazaar_Mirai_086_22305db8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22305db8d76430724f66736468f073236125ccf62572047017eaa6098b9d36e2"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-24 02:01:03"
  condition:
    hash.sha256(0, filesize) == "22305db8d76430724f66736468f073236125ccf62572047017eaa6098b9d36e2"
}

rule MalwareBazaar_ValleyRAT_087_cff390f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cff390f913abe520a3187b7e4f15b18a80ed72dccd1818e7564a04b5414805d1"
    family = "ValleyRAT"
    file_name = "1a2d4ed9e77db1c07b196b442d167166.exe"
    file_type = "exe"
    first_seen = "2026-12-24 02:00:08"
  condition:
    hash.sha256(0, filesize) == "cff390f913abe520a3187b7e4f15b18a80ed72dccd1818e7564a04b5414805d1"
}

rule MalwareBazaar_Mirai_088_e02a8e68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e02a8e68b120667747a721b4acb624a3bcdc2a88c13be68eba313e4f44b2a6fa"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-24 01:58:06"
  condition:
    hash.sha256(0, filesize) == "e02a8e68b120667747a721b4acb624a3bcdc2a88c13be68eba313e4f44b2a6fa"
}

rule MalwareBazaar_Mirai_089_7182a3ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7182a3eae2a65a9d8705af543d6ec43b7d2d57f74166a4325f05cdf59f33621d"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-24 01:58:04"
  condition:
    hash.sha256(0, filesize) == "7182a3eae2a65a9d8705af543d6ec43b7d2d57f74166a4325f05cdf59f33621d"
}

rule MalwareBazaar_Mirai_090_f01ff701
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa"
    family = "Mirai"
    file_name = "f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa"
    file_type = "elf"
    first_seen = "2026-12-24 01:56:49"
  condition:
    hash.sha256(0, filesize) == "f01ff701b9563289027692356c281b36ad0f3a21dbce876c204d6283a86f31aa"
}

rule MalwareBazaar_Mirai_091_b1623747
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b16237476bd1c27b447527bb512df4e1751202fa1f2e8c5795ab01be9ab3fbe2"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-24 01:55:05"
  condition:
    hash.sha256(0, filesize) == "b16237476bd1c27b447527bb512df4e1751202fa1f2e8c5795ab01be9ab3fbe2"
}

rule MalwareBazaar_Prometei_092_3eb4e343
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3eb4e343dc027f55e4754871d91e243ec218e975982adba82c4f0abe3a56e669"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 01:54:09"
  condition:
    hash.sha256(0, filesize) == "3eb4e343dc027f55e4754871d91e243ec218e975982adba82c4f0abe3a56e669"
}

rule MalwareBazaar_Mirai_093_7b763d1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b763d1e5de3fadc39adde1f0dec6be83651ff5eb6a4f5de0eee55698d7a3611"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-24 01:54:06"
  condition:
    hash.sha256(0, filesize) == "7b763d1e5de3fadc39adde1f0dec6be83651ff5eb6a4f5de0eee55698d7a3611"
}

rule MalwareBazaar_Mirai_094_01cf14d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01cf14d8797bb29cdeccfbfb47687f354d70070349d676a58aae61f9273444b1"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:10"
  condition:
    hash.sha256(0, filesize) == "01cf14d8797bb29cdeccfbfb47687f354d70070349d676a58aae61f9273444b1"
}

rule MalwareBazaar_Mirai_095_1d3bc8e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d3bc8e75f39da104add39ba8de4d9be2384dbdcbb10901c8e39eae5e71c9cb6"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:08"
  condition:
    hash.sha256(0, filesize) == "1d3bc8e75f39da104add39ba8de4d9be2384dbdcbb10901c8e39eae5e71c9cb6"
}

rule MalwareBazaar_Mirai_096_d149e948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d149e94843ad5a46abbf9b75f50007158faa64165e73a55daec2e369286d0368"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:05"
  condition:
    hash.sha256(0, filesize) == "d149e94843ad5a46abbf9b75f50007158faa64165e73a55daec2e369286d0368"
}

rule MalwareBazaar_Mirai_097_35106900
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "351069009eb982520e3b9404aa306d5ddc5d08964f4cfca09b8fd177b2ad008a"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-24 01:53:03"
  condition:
    hash.sha256(0, filesize) == "351069009eb982520e3b9404aa306d5ddc5d08964f4cfca09b8fd177b2ad008a"
}

rule MalwareBazaar_unknown_098_37cc2a08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
    family = "unknown"
    file_name = "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
    file_type = "elf"
    first_seen = "2026-12-24 01:51:42"
  condition:
    hash.sha256(0, filesize) == "37cc2a08d194d26b2ecdd1e09de3793dc91c9752f1873e58b47c4fb8436ac235"
}

rule MalwareBazaar_Mirai_099_2f69305b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f69305b87f27c93db3b31e2a1483f97c2191aeba2f9ca26654d07d16d5172f8"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-24 01:50:13"
  condition:
    hash.sha256(0, filesize) == "2f69305b87f27c93db3b31e2a1483f97c2191aeba2f9ca26654d07d16d5172f8"
}

rule MalwareBazaar_Prometei_100_df1c3f97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df1c3f9740f5ef9f2d8916916cb64b3cd7374ac555f42dc7afa203e0428db240"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-24 01:50:10"
  condition:
    hash.sha256(0, filesize) == "df1c3f9740f5ef9f2d8916916cb64b3cd7374ac555f42dc7afa203e0428db240"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
