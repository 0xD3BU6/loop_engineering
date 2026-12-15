# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-15

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 660 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 660 |
| Unique family labels | 7 |
| Unique file types | 4 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 57 |
| unknown | 34 |
| Prometei | 4 |
| VisionBot | 2 |
| DDoSAgent | 1 |
| CatStorm | 1 |
| Gafgyt | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 83 |
| sh | 12 |
| exe | 4 |
| vhdx | 1 |

## Per-Sample Analysis

### Sample 1: `13d4b458906fc5fa`

| Field | Value |
|---|---|
| SHA-256 | `13d4b458906fc5fa70450c483dc398af9317ff008595ab779a1b94244f9c1c1c` |
| Family label | `unknown` |
| File name | `agent.sh` |
| File type | `sh` |
| First seen | `2026-12-15 19:37:39` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bbfab7c74b3659b311ce2b108d078748` |
| SHA-1 | `c99c68b66aedf1398d23e17055822f824998de8b` |
| SHA-256 | `13d4b458906fc5fa70450c483dc398af9317ff008595ab779a1b94244f9c1c1c` |
| SHA3-384 | `4f17ac028737b2b4b1fac122d4255152e17d1e3cd0835ee44a610edc7c4970f255078b9b8428eb8c86708c5e296ef42f` |
| TLSH | `T1276134B2F575C732B145143C7C4B7296B98E117B0AA6FD89D082F810757E989F826F21` |
| SSDEEP | `96:WE9WbiVRNr4fs/5CAokTc0gbcbE3bp+bcF:d9W2R4fs/5CUc7bcbE3bp+b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_13d4b458
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13d4b458906fc5fa70450c483dc398af9317ff008595ab779a1b94244f9c1c1c"
    family = "unknown"
    file_name = "agent.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:37:39"
  condition:
    hash.sha256(0, filesize) == "13d4b458906fc5fa70450c483dc398af9317ff008595ab779a1b94244f9c1c1c"
}
```

### Sample 2: `24990fc919c6cc77`

| Field | Value |
|---|---|
| SHA-256 | `24990fc919c6cc772b10f1ef2f28f338494faa0d76dc457fe91665c90425e26f` |
| Family label | `unknown` |
| File name | `go.sh` |
| File type | `sh` |
| First seen | `2026-12-15 19:37:36` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d77ef31ad2bee09784621feb858ac336` |
| SHA-1 | `fd136444ed86b7ff3b970e8adafb2f9fb8550e9e` |
| SHA-256 | `24990fc919c6cc772b10f1ef2f28f338494faa0d76dc457fe91665c90425e26f` |
| SHA3-384 | `42a9f4f78dfcffe85165b7948db8418a3f2eb9899333a03738b6df582fb80733160f91a1609295e49b00fda1c3a47a7d` |
| TLSH | `T1B04122D3F5662435B25A983E6FCE6B445286084F8476B501B9CD78903F3CA29B938F28` |
| SSDEEP | `48:df/Z0lJMOz2+d8+eaje1MZhuzr/0fKH2C+Dpt26Y9JtYpXS5iQqQLsQq+irFyG:xKluOiodeGe2vu/oez4ptAJ4SkTgsT+Q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_24990fc9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24990fc919c6cc772b10f1ef2f28f338494faa0d76dc457fe91665c90425e26f"
    family = "unknown"
    file_name = "go.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:37:36"
  condition:
    hash.sha256(0, filesize) == "24990fc919c6cc772b10f1ef2f28f338494faa0d76dc457fe91665c90425e26f"
}
```

### Sample 3: `3fea8eddf9774527`

| Field | Value |
|---|---|
| SHA-256 | `3fea8eddf97745270ce23f891b2c8b1aff217cd456533bb528a2c9e83e52304c` |
| Family label | `unknown` |
| File name | `agent.sh` |
| File type | `sh` |
| First seen | `2026-12-15 19:37:34` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04fd592bf49d3270c225769663041ebf` |
| SHA-1 | `1f425dc9e4b0411f852b446fbba7432af3fd6abd` |
| SHA-256 | `3fea8eddf97745270ce23f891b2c8b1aff217cd456533bb528a2c9e83e52304c` |
| SHA3-384 | `c7d4e0052bc70b2db5cb7e3da17fb4af2d86ed4e94a16bcc7a5c6bc1c2c434de0ee934b1982f31ae2e50350a7d7d4d14` |
| TLSH | `T13C6146B2F675C732B145143C7C4E7196B98E017B0AA6FD89D0C2F810757E989F816F21` |
| SSDEEP | `48:W6RlF59kPbU7+m/cFGSyrSvfsdFpDMjzvErkTsfllij553sbBAy3sbBBP4Jy3sbf:WE9WbiVRNr4fs/aokTc0gbcbE3bp+bcF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_3fea8edd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fea8eddf97745270ce23f891b2c8b1aff217cd456533bb528a2c9e83e52304c"
    family = "unknown"
    file_name = "agent.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:37:34"
  condition:
    hash.sha256(0, filesize) == "3fea8eddf97745270ce23f891b2c8b1aff217cd456533bb528a2c9e83e52304c"
}
```

### Sample 4: `a50228a5d0f6b36e`

| Field | Value |
|---|---|
| SHA-256 | `a50228a5d0f6b36efb11ae32aea8762d7060cad111d2c3f24a49dafd0d4cd0ff` |
| Family label | `unknown` |
| File name | `MMaaRRiiOisecTanee.i486` |
| File type | `elf` |
| First seen | `2026-12-15 19:37:30` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e017f0bd2316cf81081e21e9afc015b` |
| SHA-1 | `af3beb33016b1546f360de27ff8718c454ea0a73` |
| SHA-256 | `a50228a5d0f6b36efb11ae32aea8762d7060cad111d2c3f24a49dafd0d4cd0ff` |
| SHA3-384 | `67ee073bd90293e7ec2494db6273b5b87272e641277b12391d1c9dd857393ec3a263736c9e7944829f6296bd53176c98` |
| TLSH | `T1F4834B46EAC7F9F0CD4609B8106BFB36D53668323121DFF7DBC4B967A9A1241906326C` |
| TELFHASH | `t17821033906e15dd4fbd08503e74f2370cc4da9bb3020329647f999503792682227ad3c` |
| SSDEEP | `1536:NmfxffVa83gtfA6rFZY85WC8c5i7ERATO7d7/fzNSbY1LLp:M1fYXLJuC8cs7chcbC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_a50228a5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a50228a5d0f6b36efb11ae32aea8762d7060cad111d2c3f24a49dafd0d4cd0ff"
    family = "unknown"
    file_name = "MMaaRRiiOisecTanee.i486"
    file_type = "elf"
    first_seen = "2026-12-15 19:37:30"
  condition:
    hash.sha256(0, filesize) == "a50228a5d0f6b36efb11ae32aea8762d7060cad111d2c3f24a49dafd0d4cd0ff"
}
```

### Sample 5: `98a5ff526bcdc19f`

| Field | Value |
|---|---|
| SHA-256 | `98a5ff526bcdc19f755a583b6436331921853e93869d435699132e1de24164c5` |
| Family label | `unknown` |
| File name | `bot_mipsel` |
| File type | `elf` |
| First seen | `2026-12-15 19:34:29` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68d48fa1cbfd02e458f84c61560897b8` |
| SHA-1 | `850cb84f92ca4469f47d70c2e90993fb7f3e6910` |
| SHA-256 | `98a5ff526bcdc19f755a583b6436331921853e93869d435699132e1de24164c5` |
| SHA3-384 | `8e368ccdd0da96249a46ad0c3475b62bf17e0d130a73417dfa64b34dfe8260b5233df286bf395ecbe5382cbaed7e1893` |
| TLSH | `T17B46D715AC842BA7C02C4F7584EACE5622B45D144AF14A3A26A4FFEDBC762757F07C8C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `24576:GJ/JLEFTY4dZS14ANX1U1IDnNwP1u+KNtHGNYpZ5/L3N9nga90H5lsJEpMqlzcfH:ZF3SF/nlguw9RSTPFBE0sLT3tcvN777N` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_98a5ff52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98a5ff526bcdc19f755a583b6436331921853e93869d435699132e1de24164c5"
    family = "unknown"
    file_name = "bot_mipsel"
    file_type = "elf"
    first_seen = "2026-12-15 19:34:29"
  condition:
    hash.sha256(0, filesize) == "98a5ff526bcdc19f755a583b6436331921853e93869d435699132e1de24164c5"
}
```

### Sample 6: `05c903621106b1f3`

| Field | Value |
|---|---|
| SHA-256 | `05c903621106b1f3195fcbce11a78448fb3f1677e05b01078783f7e460a6cf60` |
| Family label | `unknown` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-15 19:32:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `91a52998b94bdba4db9d4bda2b891af2` |
| SHA-1 | `c3fd4bb8222caa9768ad6ea7d1fd787547e82c3a` |
| SHA-256 | `05c903621106b1f3195fcbce11a78448fb3f1677e05b01078783f7e460a6cf60` |
| SHA3-384 | `4f3931defce0be47682ac0851efb87ee964bce5a0242c14ed5618c6a616a8f09725e134434ab503a3ec06fa9058d0e33` |
| TLSH | `T15F660787B9D24942C4E43A77BCBE81C432631EB99B8B52566D05FE383EBE1D90E34714` |
| TELFHASH | `t192d05ea5df5d23cd6bd0658108cc13798ec03efc13a0bb998e8d225a0a154cb30d9428` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:1SSyrc9SMBWAk4INzcq6BMFVPmK4zfxWCl84mOlzelEg5EH:USyz20YNDq4mOlzKEH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_05c90362
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05c903621106b1f3195fcbce11a78448fb3f1677e05b01078783f7e460a6cf60"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-15 19:32:22"
  condition:
    hash.sha256(0, filesize) == "05c903621106b1f3195fcbce11a78448fb3f1677e05b01078783f7e460a6cf60"
}
```

### Sample 7: `6e030d55fa4c0abe`

| Field | Value |
|---|---|
| SHA-256 | `6e030d55fa4c0abe877c04b8dc2cb4a352ce046aa8f74ab9696d88e19e65e7f4` |
| Family label | `unknown` |
| File name | `Invoice_523.vhdx` |
| File type | `vhdx` |
| First seen | `2026-12-15 19:32:18` |
| Reporter | `rifteyy` |
| Tags | `vhdx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ecc8a99bc595a70bb5e2677f39f4ab4` |
| SHA-1 | `356d98a13c13e506eea8aaf413ad0913e923ce28` |
| SHA-256 | `6e030d55fa4c0abe877c04b8dc2cb4a352ce046aa8f74ab9696d88e19e65e7f4` |
| SHA3-384 | `1eda3aae8a52422d4428a07e01c15568d26735151c49d70795520cfd520b09772eb4e887e055003013515a3a08a65d93` |
| TLSH | `T1B538DF03F635FC76F95D39F0D8888B512E6E7C1A474376E336B6FA1A9A331C15A21242` |
| SSDEEP | `98304:X+zK7AVo8olTiMX72zQcp3LAKd2hHxdMSivGYKSPO8vlWFo7oix:FJ1XCzH3LwDHiFP/lWC7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `vhdx`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_6e030d55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e030d55fa4c0abe877c04b8dc2cb4a352ce046aa8f74ab9696d88e19e65e7f4"
    family = "unknown"
    file_name = "Invoice_523.vhdx"
    file_type = "vhdx"
    first_seen = "2026-12-15 19:32:18"
  condition:
    hash.sha256(0, filesize) == "6e030d55fa4c0abe877c04b8dc2cb4a352ce046aa8f74ab9696d88e19e65e7f4"
}
```

### Sample 8: `0174c961637ee4f4`

| Field | Value |
|---|---|
| SHA-256 | `0174c961637ee4f458cba565b2ed26dae8024afad8bc6ffa682126b928619cd4` |
| Family label | `unknown` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-15 19:31:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab982f3cd937c89b86450e214efe0897` |
| SHA-1 | `bf15eeed54b8674f189ff856930f658dcc399b1f` |
| SHA-256 | `0174c961637ee4f458cba565b2ed26dae8024afad8bc6ffa682126b928619cd4` |
| SHA3-384 | `20eefd19aab14d4cfa58c11a8d39e972753151806679fa486f62e0b82d200debcd0cb50496094f6f1008c86f92636e46` |
| TLSH | `T1CC853312B9F89DE979743069EFB65170BE442834F849B4B89837345EDA8A41FD30E2CD` |
| TELFHASH | `t11090021a46075ce8c5315500928b1352055621ef232885e38b401c9021414e0b402505` |
| SSDEEP | `49152:RUdvN2PW6FTOOvsT/aBks7yyQLOEcZ8zV:FsT/aBkxyQLOmV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_0174c961
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0174c961637ee4f458cba565b2ed26dae8024afad8bc6ffa682126b928619cd4"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-15 19:31:36"
  condition:
    hash.sha256(0, filesize) == "0174c961637ee4f458cba565b2ed26dae8024afad8bc6ffa682126b928619cd4"
}
```

### Sample 9: `e6d80ef385502138`

| Field | Value |
|---|---|
| SHA-256 | `e6d80ef385502138e1bbedb2a944a64481dada0a06153083034c5d175be651e9` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-15 19:31:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c269d5c433847f594daa795dd38f9089` |
| SHA-1 | `d9b5afd08ec301ab3ec7cafdeaac6531c1c603ac` |
| SHA-256 | `e6d80ef385502138e1bbedb2a944a64481dada0a06153083034c5d175be651e9` |
| SHA3-384 | `d3b2eed804bf4f987f1058beb9b13e40a61cefc81c3a0bbeb2578bea686602e37050c88920310a1752679ecffc28bb3b` |
| TLSH | `T1FF556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSJ:SDjxB4m5n8XlaPWi+d+a4TjxQP4T` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_009_e6d80ef3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6d80ef385502138e1bbedb2a944a64481dada0a06153083034c5d175be651e9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:31:34"
  condition:
    hash.sha256(0, filesize) == "e6d80ef385502138e1bbedb2a944a64481dada0a06153083034c5d175be651e9"
}
```

### Sample 10: `1ac36a7b77bba144`

| Field | Value |
|---|---|
| SHA-256 | `1ac36a7b77bba1447995fd25d570a34d904fb3b86d8e763268b3ce6312da29b1` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-15 19:31:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fcbebe87d734ab248b8815d367ecdf04` |
| SHA-1 | `351bc99699b3f7a3a39d021f1da25b3df5ae71e8` |
| SHA-256 | `1ac36a7b77bba1447995fd25d570a34d904fb3b86d8e763268b3ce6312da29b1` |
| SHA3-384 | `6717fe530f4cc545750723d86fd9af08a1a4c64271cdce24d06d0502c3c741ef5dc1eeeafee9dddb765e784c8328efce` |
| TLSH | `T10FE3BF22DAB45EA5D01856B4F0F4CF3D5F33A5B0404B3EB799E9C65A9083D88B14E7B8` |
| SSDEEP | `3072:k9vbNsDcFa0ZjSBsHD5l6avCnTMxkv+HiM72RjM3d:SvbODSau2sjCaOU1iM72Rjq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_1ac36a7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ac36a7b77bba1447995fd25d570a34d904fb3b86d8e763268b3ce6312da29b1"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:31:31"
  condition:
    hash.sha256(0, filesize) == "1ac36a7b77bba1447995fd25d570a34d904fb3b86d8e763268b3ce6312da29b1"
}
```

### Sample 11: `2aea7c4804eb84fd`

| Field | Value |
|---|---|
| SHA-256 | `2aea7c4804eb84fd17f7a7628bcbb3fabb479f23d409b9e9f4ad0dbf667a5fde` |
| Family label | `Mirai` |
| File name | `zerspc` |
| File type | `elf` |
| First seen | `2026-12-15 19:30:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ccde3aee28c8c04e10e92b8e68427c16` |
| SHA-1 | `62d06c7966695ce20074c38221d4ee8bcb4fa63f` |
| SHA-256 | `2aea7c4804eb84fd17f7a7628bcbb3fabb479f23d409b9e9f4ad0dbf667a5fde` |
| SHA3-384 | `fd3f5029ad4a982a559d29d19f660ab19493976a78a4b3e70df3fd16298fabaeea13b1bd16764b61615a679d2e0a9e8c` |
| TLSH | `T17BF36D2279791D2BC4C464BA22F78735F2B2638924BCC61EBDE10D8CEF6525032576F9` |
| SSDEEP | `3072:KYEAK6B9j2gPzoNu0xLXEDmNwWcM72fhtNm:KYTpPzEu9mNxcM72fhvm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_2aea7c48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2aea7c4804eb84fd17f7a7628bcbb3fabb479f23d409b9e9f4ad0dbf667a5fde"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:30:38"
  condition:
    hash.sha256(0, filesize) == "2aea7c4804eb84fd17f7a7628bcbb3fabb479f23d409b9e9f4ad0dbf667a5fde"
}
```

### Sample 12: `68033a40209cb81e`

| Field | Value |
|---|---|
| SHA-256 | `68033a40209cb81e24aa3b4e2d710bfb37cf5702504fd3a4c3842b3b0f49459c` |
| Family label | `DDoSAgent` |
| File name | `bot_mips` |
| File type | `elf` |
| First seen | `2026-12-15 19:30:36` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `388971453a0a87d6c971c1802a3f45b1` |
| SHA-1 | `d734bcfb680b1bfc750f63bc8a5391784a7fc638` |
| SHA-256 | `68033a40209cb81e24aa3b4e2d710bfb37cf5702504fd3a4c3842b3b0f49459c` |
| SHA3-384 | `bed8999dcd85a9f8a668eb47db3fe0b00b7503e95321093672f32a9aeb7a070acb9f3e363e8110a69b6d68c7e92d083d` |
| TLSH | `T17E4608137E28D70FC22922345CB9CED46B291C4646D69517B3A2F31AA9F20BC596FCF1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:5L2rM0DJJO5nbmm0VHEhcw/EZp5gp8s9kaMPzwPxzIUr6CfkfsXwURM0b4nD1XCj:S4lXwUlclzAAunn` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_012_68033a40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68033a40209cb81e24aa3b4e2d710bfb37cf5702504fd3a4c3842b3b0f49459c"
    family = "DDoSAgent"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-15 19:30:36"
  condition:
    hash.sha256(0, filesize) == "68033a40209cb81e24aa3b4e2d710bfb37cf5702504fd3a4c3842b3b0f49459c"
}
```

### Sample 13: `6420737499f4ed2f`

| Field | Value |
|---|---|
| SHA-256 | `6420737499f4ed2f6a38258ee30ba9a387bf25e9a48b613e1bed7becf83f7b7b` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-15 19:30:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `daa7b525924c33c13ce99c4ff6038f97` |
| SHA-1 | `e92f5bac36e0e64eed37ad513382236136ce3c74` |
| SHA-256 | `6420737499f4ed2f6a38258ee30ba9a387bf25e9a48b613e1bed7becf83f7b7b` |
| SHA3-384 | `fd2afec2ea4f1011b0c995fc4bc49539fb982e6cd90bf4f19f945215819e8a798a3df82cc83f39046a3e84ffcdb5c0a4` |
| TLSH | `T194F37D0577090947E16B1DB0363F27E6D3FE9AD010F0A689395EBB4E8272E761189ECD` |
| SSDEEP | `3072:oNvWHjW+wDa1qb7gIkwwIOU9SsRoLbx2PoMp4M72hOMz1:oN+KXDYqX5k5IOUvCbx2wo4M72hOC1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_64207374
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6420737499f4ed2f6a38258ee30ba9a387bf25e9a48b613e1bed7becf83f7b7b"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:30:33"
  condition:
    hash.sha256(0, filesize) == "6420737499f4ed2f6a38258ee30ba9a387bf25e9a48b613e1bed7becf83f7b7b"
}
```

### Sample 14: `1dc44cec4c27efa1`

| Field | Value |
|---|---|
| SHA-256 | `1dc44cec4c27efa1d57672f30415cf890176c085252737801759625e90b0169c` |
| Family label | `unknown` |
| File name | `13` |
| File type | `elf` |
| First seen | `2026-12-15 19:29:30` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e08514da230a594c09ddaac0079fbe97` |
| SHA-1 | `924f1866ff133d0e31b2e529f971ffa6b4d2277b` |
| SHA-256 | `1dc44cec4c27efa1d57672f30415cf890176c085252737801759625e90b0169c` |
| SHA3-384 | `d3a6208f2b774b97fe9b456b90585925b81b1a43cd2cd931d7f8edf41733b36bc8c7caefaf5c5a7a4a8862d7607b412e` |
| TLSH | `T16F66F7C1ED91D24AC63D6D31EFEAEFD8D2262E315D885A4AC9C8F73E5CB214480F55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:HaTw8lJrbxlN2mQQkSDYzo29Sb2L16kU30EcmJvgDQ7NFgljJ2p6w/HHDt5E0:HaTw8lJrbx72AkSA9BQgV2Aw/nDjE0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_1dc44cec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1dc44cec4c27efa1d57672f30415cf890176c085252737801759625e90b0169c"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-15 19:29:30"
  condition:
    hash.sha256(0, filesize) == "1dc44cec4c27efa1d57672f30415cf890176c085252737801759625e90b0169c"
}
```

### Sample 15: `93c24d9e7439a204`

| Field | Value |
|---|---|
| SHA-256 | `93c24d9e7439a20494a4601694daf292f636131cfafe1e17d99df68056bea467` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-15 19:28:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6d2b75fa91c984044b2364f1a054bbb` |
| SHA-1 | `af20b50e174f0f63fee2960d668a106937a20c65` |
| SHA-256 | `93c24d9e7439a20494a4601694daf292f636131cfafe1e17d99df68056bea467` |
| SHA3-384 | `f943ad7b5c1061e21a2e94a04dbece07c182c2f5b0d60d81f24285163d7d5a7753a9b6d741cfcc267d463259c0a3d21b` |
| TLSH | `T151F33C46BD919B22D5C226BBFE1E528D331317B8D3DE72129E146B64738B86B0F3B501` |
| TELFHASH | `t1fbc0128025de5994eb800518b4e95b68a110b4be525935d25685cb67c113ca6f024702` |
| SSDEEP | `3072:qMjqoHf1IPynLi4WADTs1ZtvJa4B8IuhbIaeSbDasDfAEyx8M72ALMYc:qMWcIKnLi4WAERj+Nh8aNNfAn8M72ALZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_93c24d9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93c24d9e7439a20494a4601694daf292f636131cfafe1e17d99df68056bea467"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-15 19:28:28"
  condition:
    hash.sha256(0, filesize) == "93c24d9e7439a20494a4601694daf292f636131cfafe1e17d99df68056bea467"
}
```

### Sample 16: `9f4a5f24016b88c1`

| Field | Value |
|---|---|
| SHA-256 | `9f4a5f24016b88c10996b579bb525432eb24de899e05672aaf63c4f60a98545a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-15 19:27:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54124cef6b760415b1ca9a1aeac7a536` |
| SHA-1 | `62086dc283279253b8fad1efd8861eb78ffed1fc` |
| SHA-256 | `9f4a5f24016b88c10996b579bb525432eb24de899e05672aaf63c4f60a98545a` |
| SHA3-384 | `253fede6b0bf229483cd3b51f0d8da3d6c6671c03eda65893af1aa5c02dbd4a8a8994e726b5d72d5036b3933fc6f5d5d` |
| TLSH | `T1FF556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS6:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_016_9f4a5f24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f4a5f24016b88c10996b579bb525432eb24de899e05672aaf63c4f60a98545a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:27:31"
  condition:
    hash.sha256(0, filesize) == "9f4a5f24016b88c10996b579bb525432eb24de899e05672aaf63c4f60a98545a"
}
```

### Sample 17: `4b340ea1838ac087`

| Field | Value |
|---|---|
| SHA-256 | `4b340ea1838ac087fe93a0e2dd885c40ade74a98e76f18b32e987397f65d7906` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.aarch64` |
| File type | `elf` |
| First seen | `2026-12-15 19:26:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddd5212b5da98b56946769dd2ab63dbf` |
| SHA-1 | `863c18f759573db409d80509f408642fe338577d` |
| SHA-256 | `4b340ea1838ac087fe93a0e2dd885c40ade74a98e76f18b32e987397f65d7906` |
| SHA3-384 | `5804c9a0305421b7303604fd484b7ce5f949123032511ff53fc68fea06ba4e03a213af92bad95f035f181457ff8bb70a` |
| TLSH | `T11AF34C46EA409A13C4C61777FAAF014D3322E759E3DB33068D185FB43F86A5E4E67606` |
| TELFHASH | `t10721dfb69b21573a5a61cc5489ee53b2162c97166389ff33ef34848c20190dee63bc5f` |
| SSDEEP | `3072:ZIuAQsOqvH5Wu+/0nbfN7NYqJ3T6IajHqnz+mWYAmfqsaM/9/hAr:2fqqvH5WuNnblpRajHqnz1WKfqRM/95Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_4b340ea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b340ea1838ac087fe93a0e2dd885c40ade74a98e76f18b32e987397f65d7906"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.aarch64"
    file_type = "elf"
    first_seen = "2026-12-15 19:26:33"
  condition:
    hash.sha256(0, filesize) == "4b340ea1838ac087fe93a0e2dd885c40ade74a98e76f18b32e987397f65d7906"
}
```

### Sample 18: `de07e21e3449cacb`

| Field | Value |
|---|---|
| SHA-256 | `de07e21e3449cacb24e77fe11a1b9abcb373659e2031dfcbd1c10b81a1ffab06` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-15 19:26:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f9ba5e1b1c8c537427ec945761ca409` |
| SHA-1 | `8f1a89c8527428cdcf7acf7ebc11a7f7960aa90c` |
| SHA-256 | `de07e21e3449cacb24e77fe11a1b9abcb373659e2031dfcbd1c10b81a1ffab06` |
| SHA3-384 | `246737f3098f305c9423d4b93adaf4bda1fc69881d89b14a28c81a72588ab80040af3c695cf530b66d90547727b8f4ce` |
| TLSH | `T128F33B85BD419A22C6C625BBFB1E438D372713B8C3DA71039D296F24778B86A0E3B545` |
| TELFHASH | `t149716626ee581abc77e480a4c2ff513afbb531991b152053c50ceaaf5f83c817536817` |
| SSDEEP | `3072:41N0rsasxXGgVzELtR4XFsiR9t8mdNZ+NjTzwxJHZYQIC5vMwhTuMo:41S4asxXGgVzwgW+wJFzwvHCQICWwVuB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_de07e21e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de07e21e3449cacb24e77fe11a1b9abcb373659e2031dfcbd1c10b81a1ffab06"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-15 19:26:30"
  condition:
    hash.sha256(0, filesize) == "de07e21e3449cacb24e77fe11a1b9abcb373659e2031dfcbd1c10b81a1ffab06"
}
```

### Sample 19: `5e520499fb4eded2`

| Field | Value |
|---|---|
| SHA-256 | `5e520499fb4eded2e77d112a01c5389cc9241ee5b9b0713cbd30f3d38fc24c0d` |
| Family label | `unknown` |
| File name | `fontdrvhost.exe` |
| File type | `exe` |
| First seen | `2026-12-15 19:26:22` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07ce911d6ddb2628e645f477ed1581f8` |
| SHA-1 | `a38027564e5fa6e785fa87a8682ddac643c7bcb1` |
| SHA-256 | `5e520499fb4eded2e77d112a01c5389cc9241ee5b9b0713cbd30f3d38fc24c0d` |
| SHA3-384 | `98475f6be4d74ba7fffcc2310e6538b84302a8173bc9e9ab0fa34e0d740474b72bbe8bf20c7b3b4d0e507c86b3e7f737` |
| IMPHASH | `72dade3febee2a5263b110014e04a09b` |
| TLSH | `T14DF45A23F3A3A0FCC62BE03542575776BE22F8550120AE3F16A5DF716D61E209B1EB64` |
| SSDEEP | `6144:0xRV0xy8FYJi3iGTbDd/4X9tPe501Hm3GWNwCSQxmeG+Wjr9wNDskEKnR8cODag1:0N0p3X94zm5IHMX/SXe8/9wVd4rke` |
| ICON-DHASH | `e6d2d2d2c2d2d2cc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_5e520499
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e520499fb4eded2e77d112a01c5389cc9241ee5b9b0713cbd30f3d38fc24c0d"
    family = "unknown"
    file_name = "fontdrvhost.exe"
    file_type = "exe"
    first_seen = "2026-12-15 19:26:22"
  condition:
    hash.sha256(0, filesize) == "5e520499fb4eded2e77d112a01c5389cc9241ee5b9b0713cbd30f3d38fc24c0d"
}
```

### Sample 20: `5b1a5e86066efcab`

| Field | Value |
|---|---|
| SHA-256 | `5b1a5e86066efcabf89540564317f4d51460bb097602b9ccf611f7187de84836` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-15 19:25:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ba5aac30cbe9c28ada25f23681775a0` |
| SHA-1 | `03a84a86d6debf8e5312b81b9d243653a6ac442c` |
| SHA-256 | `5b1a5e86066efcabf89540564317f4d51460bb097602b9ccf611f7187de84836` |
| SHA3-384 | `4ca0719c787355c80098d362f93390c23e87d83686d7dd5ec18673d5c6ee4de2ebbd4ebbdf3d060ca69fa194f2109ffd` |
| TLSH | `T12EF32A45BD51DA22C6C625BBFB1E438D372713B8C3DA72039E196F24238B86B0F7A545` |
| TELFHASH | `t1e1812322ea580a7c77d18190c29a653eebf4359d53292452c61eeb1f5e03cd1f53ec13` |
| SSDEEP | `3072:jA71Nw336gInL1L0pLe3WdT1ROo0TjYF/SdxgIjhb2Ml:jAZWHMnJczUjsF/SsIjx2M` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_5b1a5e86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b1a5e86066efcabf89540564317f4d51460bb097602b9ccf611f7187de84836"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:25:31"
  condition:
    hash.sha256(0, filesize) == "5b1a5e86066efcabf89540564317f4d51460bb097602b9ccf611f7187de84836"
}
```

### Sample 21: `3942c2478e7505d4`

| Field | Value |
|---|---|
| SHA-256 | `3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec` |
| Family label | `unknown` |
| File name | `fontdrvhost.exe` |
| File type | `exe` |
| First seen | `2026-12-15 19:25:23` |
| Reporter | `rifteyy` |
| Tags | `exe, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `081f84c00b090f2e954fee9e6ea49778` |
| SHA-1 | `b06ba46688f0e3b30b82d80830dab6b6a747f536` |
| SHA-256 | `3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec` |
| SHA3-384 | `a8d9967c88aa09919fca8d9f3e792c17b9e945a5b35f2827753c70b8a3794c4fe4163f304729600ee9df7283822daf9a` |
| IMPHASH | `107b507ae9fee77e797dcb92480ab8ff` |
| TLSH | `T1197412B7C3B94489E8BE1B743D1AAFD215B2FDAE8F19CB08006D0A1377355FA8665311` |
| SSDEEP | `6144:Ivpyz4MFrE65d0WlBlCk+myUGFa2zCeELI4hzAH6XAVjC/KuiQ:uyMCrE6sWlnCGxGk2eeYPS0KuiQ` |
| ICON-DHASH | `e6d2d2d2c2d2d2cc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_3942c247
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec"
    family = "unknown"
    file_name = "fontdrvhost.exe"
    file_type = "exe"
    first_seen = "2026-12-15 19:25:23"
  condition:
    hash.sha256(0, filesize) == "3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec"
}
```

### Sample 22: `3112301233e54aef`

| Field | Value |
|---|---|
| SHA-256 | `3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875` |
| Family label | `unknown` |
| File name | `ZoomInstallerFull.exe` |
| File type | `exe` |
| First seen | `2026-12-15 19:24:56` |
| Reporter | `SquiblydooBlog` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92fcea24b778d7d281edec1627495760` |
| SHA-1 | `04765e8e9ac846162571b238e17144b9acc7e5fc` |
| SHA-256 | `3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875` |
| SHA3-384 | `7d53645dce8a562959d330db0388a43b15ea9f19098d4054f43a7a246704fbfd5e12ccc15e7fb38653c26e2018dc0840` |
| IMPHASH | `88016fcdef7f227c62171d0afad9aae4` |
| TLSH | `T16087333BA38F223EE4265A357A72D634593BAA6159034C528BF4C85CCF654702D3FB4B` |
| SSDEEP | `786432:8MMRZLo07H0+OmlgwCnmxg6Ly5flCkh28cl7:TMRZL/YmlYmxg6Uzwl7` |
| ICON-DHASH | `000002c4e4010000` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_31123012
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875"
    family = "unknown"
    file_name = "ZoomInstallerFull.exe"
    file_type = "exe"
    first_seen = "2026-12-15 19:24:56"
  condition:
    hash.sha256(0, filesize) == "3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875"
}
```

### Sample 23: `1368eafca0a9d9d5`

| Field | Value |
|---|---|
| SHA-256 | `1368eafca0a9d9d5a03102b2252b2b9854cbcef4a4dbaf42487f19cfcff25af6` |
| Family label | `unknown` |
| File name | `wdx_x64.sh` |
| File type | `sh` |
| First seen | `2026-12-15 19:23:32` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `28393f907f8c5ae7196d60a896cf6ffa` |
| SHA-1 | `cf532d963f0b147f835cfd064a3ac1c7cd4bc57c` |
| SHA-256 | `1368eafca0a9d9d5a03102b2252b2b9854cbcef4a4dbaf42487f19cfcff25af6` |
| SHA3-384 | `cae48f38acc2857d54ad03f5fb33569cc68b62344bd5992853387e257693fb2e43c0a762ef89e79783f66e1f41f8fa50` |
| TLSH | `T1DCF05CF5F878D968770900B9B00B519068478C7F451B349472C2BDA86F1C739B1AE336` |
| SSDEEP | `6:hMG0AowkvrrO5lNPZdMGBs1mpk70cBNpVyGgcnyrxWJnyMWcDfrwHW1yK:O5AvKHkh12m2T3UrxHMThEK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_1368eafc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1368eafca0a9d9d5a03102b2252b2b9854cbcef4a4dbaf42487f19cfcff25af6"
    family = "unknown"
    file_name = "wdx_x64.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:23:32"
  condition:
    hash.sha256(0, filesize) == "1368eafca0a9d9d5a03102b2252b2b9854cbcef4a4dbaf42487f19cfcff25af6"
}
```

### Sample 24: `dbb70204beef378a`

| Field | Value |
|---|---|
| SHA-256 | `dbb70204beef378afac4a6f429647287dffc9f15bad0c9581db645570d911fee` |
| Family label | `unknown` |
| File name | `x64` |
| File type | `elf` |
| First seen | `2026-12-15 19:23:28` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cf0269fdd5c4ff8b3be0ef72d4c28fd6` |
| SHA-1 | `b05eff615fd71f71dec3e90aec836b17dd59a42a` |
| SHA-256 | `dbb70204beef378afac4a6f429647287dffc9f15bad0c9581db645570d911fee` |
| SHA3-384 | `fc4e88191f52b292bea49df8b01fded43195f185a4551a9b037928557c9ff273ef2b53325785d1c5e61262ebd28c5e64` |
| TLSH | `T1B4833B02B1D158FDC18BC474875FD567EA32FC2953207AAB2B90BA716F3AE601B0E751` |
| TELFHASH | `t1783157b21d997874f2fbf632b743ea61482129a401d831f5c97275f4ce427820f72872` |
| SSDEEP | `1536:pQGEp6EnfcuCcqY+2rgFUYmy5ESNykkekLQjfQIZC4M/irCnOi7YYYYYYYYYJYYb:Ep6EnfDpqY3gFVmcttkekE8A5rEa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_dbb70204
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dbb70204beef378afac4a6f429647287dffc9f15bad0c9581db645570d911fee"
    family = "unknown"
    file_name = "x64"
    file_type = "elf"
    first_seen = "2026-12-15 19:23:28"
  condition:
    hash.sha256(0, filesize) == "dbb70204beef378afac4a6f429647287dffc9f15bad0c9581db645570d911fee"
}
```

### Sample 25: `254837c6cf366393`

| Field | Value |
|---|---|
| SHA-256 | `254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599` |
| Family label | `Mirai` |
| File name | `254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599` |
| File type | `elf` |
| First seen | `2026-12-15 19:23:21` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `026ba577d4e796f5ddf3173aa65d5868` |
| SHA-1 | `64a46e17341f941fa5ed1856d5cb9d4bdc77fd18` |
| SHA-256 | `254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599` |
| SHA3-384 | `b099e0024fdfa4541646a2f76dc2f2765b9c3f0ee6f8f9e2a3b809432ffd9850eda7fddecfecd89571a446b04203992d` |
| TLSH | `T108342A8AFC81AF65D5D422BBFE2E428A331317B8D2EB71129D145F2476CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqO:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_254837c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599"
    family = "Mirai"
    file_name = "254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599"
    file_type = "elf"
    first_seen = "2026-12-15 19:23:21"
  condition:
    hash.sha256(0, filesize) == "254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599"
}
```

### Sample 26: `feda369d68a1d183`

| Field | Value |
|---|---|
| SHA-256 | `feda369d68a1d183f3f40d0651dcbc5818328c95d04735f3d54913823b567351` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-15 19:22:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5b3c702345c24e9b7186134b4814832` |
| SHA-1 | `0ba65bfcf76b53b74b1a340bbc2860540fa20bad` |
| SHA-256 | `feda369d68a1d183f3f40d0651dcbc5818328c95d04735f3d54913823b567351` |
| SHA3-384 | `ac753ea1d611557e13b91f420e0c0efd639d2df0fafa3c257e8adfc1f7b53c8e9146e4e905d55d59415fe4471bbf51a2` |
| TLSH | `T137F36CC6F001CE7EFC4AD77B41534A19F631A36571432A26A127BA93E87A1D44C2FF86` |
| SSDEEP | `3072:pCCW6iEjfyH36YirNts+idBksXewRWRPjBQkGUvvgkJlsM72T8us:pCKjfyHKYirZ6B7ajBQZUvllsM72T8us` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_feda369d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "feda369d68a1d183f3f40d0651dcbc5818328c95d04735f3d54913823b567351"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:22:34"
  condition:
    hash.sha256(0, filesize) == "feda369d68a1d183f3f40d0651dcbc5818328c95d04735f3d54913823b567351"
}
```

### Sample 27: `5efdfd1698724d50`

| Field | Value |
|---|---|
| SHA-256 | `5efdfd1698724d50b7c47be4fdf5886e6e1e23817705306c7d7aabdacf4995a1` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.spc` |
| File type | `elf` |
| First seen | `2026-12-15 19:22:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d8d7bf23fb1f757380ca13f0f7f4aa2` |
| SHA-1 | `e53958d9b615e9017c6108d57e34fc36d8675131` |
| SHA-256 | `5efdfd1698724d50b7c47be4fdf5886e6e1e23817705306c7d7aabdacf4995a1` |
| SHA3-384 | `e311d1ba660eceaf62651642a5220f9dcb0e37b677bfa8c74c20c03e643ec104667a49967a723fbd5bdf4e6645a9d143` |
| TLSH | `T1F0934A25687A2E1BC4D4A23E11F78751F2F6370E24B0C66D7D760F8EFF14680A9462B6` |
| SSDEEP | `1536:nsvBedbDdP2fRLASmwY11nLmHFeHV5MQv7vamCGOj:sJG+rmTnLkeHV5MQvXCD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_5efdfd16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5efdfd1698724d50b7c47be4fdf5886e6e1e23817705306c7d7aabdacf4995a1"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.spc"
    file_type = "elf"
    first_seen = "2026-12-15 19:22:32"
  condition:
    hash.sha256(0, filesize) == "5efdfd1698724d50b7c47be4fdf5886e6e1e23817705306c7d7aabdacf4995a1"
}
```

### Sample 28: `d5378973fd9b9fae`

| Field | Value |
|---|---|
| SHA-256 | `d5378973fd9b9faed15ae51b41bf57517f347522f098a99bfc450a75e1b24a59` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-15 19:21:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `187307035567b0f8414f60ab6af4cd5a` |
| SHA-1 | `5370fd68529eab8ce85bfe0d31c542be6659d4cb` |
| SHA-256 | `d5378973fd9b9faed15ae51b41bf57517f347522f098a99bfc450a75e1b24a59` |
| SHA3-384 | `d16241f5681e7620c3c34c514f8b9545225c536870296c6ab6b1a2612cf72f983a8107d72a494fcca6cbdfe1e77a7184` |
| TLSH | `T18D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS6:SDjxB4m5n8XlaPWi+d+a4TjxQP48` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_028_d5378973
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5378973fd9b9faed15ae51b41bf57517f347522f098a99bfc450a75e1b24a59"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:36"
  condition:
    hash.sha256(0, filesize) == "d5378973fd9b9faed15ae51b41bf57517f347522f098a99bfc450a75e1b24a59"
}
```

### Sample 29: `d8c39235c5bc1319`

| Field | Value |
|---|---|
| SHA-256 | `d8c39235c5bc13192a64bd46b9fe4db7437fb8a186e51e9b21b690331d56cecb` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.arm5` |
| File type | `elf` |
| First seen | `2026-12-15 19:21:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b75c5e560ed4466a3c132ca39ab75601` |
| SHA-1 | `e1ebd429d27396bbde9cad1a4c5e2fea39e5f0d0` |
| SHA-256 | `d8c39235c5bc13192a64bd46b9fe4db7437fb8a186e51e9b21b690331d56cecb` |
| SHA3-384 | `1cf224cdf5e9d3d8d70e65217982ce5722895c228ca9ef482ec01911861a9b977c4d051578652a39466f293caa53ec1c` |
| TLSH | `T11C931882BC81EA26C7D0137BFA6F108D331567DCE1DA32429D251FA47B9A81F0D6B746` |
| TELFHASH | `t17be06812df54219c77e6116630bc740509fdb1fd38481d465778845f0853cc7203951e` |
| SSDEEP | `1536:piAuPwhodtScTXATIkBBMvQtcm9sO1SFPMD58B8t46mxA2J65JZ:pb4whozRkt46dts841xPJ6t` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_d8c39235
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8c39235c5bc13192a64bd46b9fe4db7437fb8a186e51e9b21b690331d56cecb"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.arm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:33"
  condition:
    hash.sha256(0, filesize) == "d8c39235c5bc13192a64bd46b9fe4db7437fb8a186e51e9b21b690331d56cecb"
}
```

### Sample 30: `3a5c40582bef1878`

| Field | Value |
|---|---|
| SHA-256 | `3a5c40582bef1878656b56589694a54ce36d18459fc356dbfa98719356433324` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-15 19:21:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79be27fd05ec912e03dfcb1da8efad4c` |
| SHA-1 | `050975b8b6814687276c76c282817b567bae366c` |
| SHA-256 | `3a5c40582bef1878656b56589694a54ce36d18459fc356dbfa98719356433324` |
| SHA3-384 | `fc2124920dcee1dae7b6bc88a13b058a847a5a367d197ba91c142150df5739ceafe287234cd4777805da6718e9b828ba` |
| TLSH | `T1A0F33A45BD41DA22C6C625B7FB1E438D3B2713B8C3DA72039E196F14638B86B0E3A645` |
| TELFHASH | `t18681266aab9819bc77d580e082ea263de7e5356d57181443c61ed61f6e53cc2f03ac13` |
| SSDEEP | `3072:UkbhJBWkmlhBSIm4OodnEI81mNkG0U3yLAoY1BSlmg53hbmM5:UkdJBrKhwIm5mXWGCLAP1BSB53xmg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_3a5c4058
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a5c40582bef1878656b56589694a54ce36d18459fc356dbfa98719356433324"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:31"
  condition:
    hash.sha256(0, filesize) == "3a5c40582bef1878656b56589694a54ce36d18459fc356dbfa98719356433324"
}
```

### Sample 31: `6980899c3907d74f`

| Field | Value |
|---|---|
| SHA-256 | `6980899c3907d74fd2e2124d4ba0c7078ac052e1affa7f84bd0aa35e00c59d05` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-15 19:21:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a064a4c587ea51b6a5bece24a7b5af0e` |
| SHA-1 | `14e1a24f32b083314ba3ab666ec864cc4bd0069c` |
| SHA-256 | `6980899c3907d74fd2e2124d4ba0c7078ac052e1affa7f84bd0aa35e00c59d05` |
| SHA3-384 | `a6905fde59db1c847ec183c14d9e09d16aa12574ee70388ea31a2066d87046e95a0781bf5c781e771fa0fb112f2d4160` |
| TLSH | `T180556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSs:SDjxB4m5n8XlaPWi+d+a4TjxQP4C` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_031_6980899c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6980899c3907d74fd2e2124d4ba0c7078ac052e1affa7f84bd0aa35e00c59d05"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:28"
  condition:
    hash.sha256(0, filesize) == "6980899c3907d74fd2e2124d4ba0c7078ac052e1affa7f84bd0aa35e00c59d05"
}
```

### Sample 32: `32ce34b7d036c67e`

| Field | Value |
|---|---|
| SHA-256 | `32ce34b7d036c67ec80fdfd3d0be15a3303064fa8e1b2e99b8dea5269b03a50c` |
| Family label | `Mirai` |
| File name | `nklmpsl` |
| File type | `elf` |
| First seen | `2026-12-15 19:20:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e42b10dc3b54a2bbcdd0a64e9b79cd7f` |
| SHA-1 | `50ea1841cefca9bb88d9e986ee8ca8c9a62aa4d1` |
| SHA-256 | `32ce34b7d036c67ec80fdfd3d0be15a3303064fa8e1b2e99b8dea5269b03a50c` |
| SHA3-384 | `5f8001a8dbf0598f3bff8650234ccb0162b59e039689ffab3be73b05ba5b48a5e09a61b9296786fff3d1137dfbd8d17d` |
| TLSH | `T17214190ABB210FFBD86FCD3786F90B46258C551322A83B753674D918F64B24F5AE3864` |
| SSDEEP | `3072:IS2tRO8UFd3PPtf9p/nuKxQQCKcLgbAN1/M72QYMoU58:Uts8UXx9hufIcLT7/M72QYBQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_032_32ce34b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32ce34b7d036c67ec80fdfd3d0be15a3303064fa8e1b2e99b8dea5269b03a50c"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:20:37"
  condition:
    hash.sha256(0, filesize) == "32ce34b7d036c67ec80fdfd3d0be15a3303064fa8e1b2e99b8dea5269b03a50c"
}
```

### Sample 33: `70420684fb41bc5e`

| Field | Value |
|---|---|
| SHA-256 | `70420684fb41bc5e5100e2d260b0d53aa13f92b49a07a4fdbe9c746ed6ff0042` |
| Family label | `unknown` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-15 19:20:35` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c8d58309e74c9a66911448d61ee0b50a` |
| SHA-1 | `a5abc71539210f977778e4e9fc58597e13257794` |
| SHA-256 | `70420684fb41bc5e5100e2d260b0d53aa13f92b49a07a4fdbe9c746ed6ff0042` |
| SHA3-384 | `a76f6b00f9fc06259b15d1b5ef575493abd920fc1c5453da8507c162d34eaaa039ad7d028b37b32a72c385e44334b42b` |
| TLSH | `T144A533E001653B0BBC7A435620B665B1A6EC667D55DB4220863E3BFF07C153A7FD4E0A` |
| SSDEEP | `49152:4UTgUt84BCCukPU+7xSeuvmH/UciUxHQsRZuE8RKMw/KEv1JBlow:BTtO4BYaUG02k6xruEKE/KEv5aw` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_70420684
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70420684fb41bc5e5100e2d260b0d53aa13f92b49a07a4fdbe9c746ed6ff0042"
    family = "unknown"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-15 19:20:35"
  condition:
    hash.sha256(0, filesize) == "70420684fb41bc5e5100e2d260b0d53aa13f92b49a07a4fdbe9c746ed6ff0042"
}
```

### Sample 34: `17fb66a34fd0e964`

| Field | Value |
|---|---|
| SHA-256 | `17fb66a34fd0e9643ae9b93b8535e5de71e3c2c998caaa2f7d78ab2f1da483dd` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-15 19:20:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a21a5d11965c47ec49871b1da57703b` |
| SHA-1 | `0652bec01d33c408ea3ce1996bd973beb68d580e` |
| SHA-256 | `17fb66a34fd0e9643ae9b93b8535e5de71e3c2c998caaa2f7d78ab2f1da483dd` |
| SHA3-384 | `59dfbd7c90f43db3c17c97c63705a3e7720c34fd0d464e1ffb695b68e100d87cba5fbd061bd456f3a18d687453cebf85` |
| TLSH | `T10EF37D05B7190997E1671DB03A3F27E2D3EE9AD010F0E289255FBB4E9272E721185ECD` |
| SSDEEP | `3072:SbXwKlmMrcor8YLU7xlVjgl43I+k/yXibu2SLMh6DM72NLMgK:S8KlhzrRY7DVkkI+kaibu2MwsM72NLpK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_17fb66a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17fb66a34fd0e9643ae9b93b8535e5de71e3c2c998caaa2f7d78ab2f1da483dd"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:20:32"
  condition:
    hash.sha256(0, filesize) == "17fb66a34fd0e9643ae9b93b8535e5de71e3c2c998caaa2f7d78ab2f1da483dd"
}
```

### Sample 35: `2986fea23f8874b4`

| Field | Value |
|---|---|
| SHA-256 | `2986fea23f8874b4c3d8a4c46ae91f644a29608eb2210eb519dffca75515b2f3` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.arm` |
| File type | `elf` |
| First seen | `2026-12-15 19:19:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb9c5c79383ed0363ec02078568802ea` |
| SHA-1 | `925f89ca0b4ca986655cf3b18f38fa5136328032` |
| SHA-256 | `2986fea23f8874b4c3d8a4c46ae91f644a29608eb2210eb519dffca75515b2f3` |
| SHA3-384 | `d74828eb823ff5d087ed02437cdc165fee667274bbaae2f55986b87c0c8915cabb0c49310ccf594b003e33517ad03214` |
| TLSH | `T1FB931782BC81EA16C7D0137BFA6F108E331567D8E1DA3242DD251FA07B9A81F0D6B756` |
| TELFHASH | `t1ea41a95bffa5168c7bef825c62b5a01d5aec30cc27291046df3c638f89125c2712e81b` |
| SSDEEP | `1536:XvcKT/E1/AOVpUyM2ZdcggAtlSk1jILrRBDi38B8t46C7jQJaZJi:XvpT/Exy21K/jWs84J78Ja2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_2986fea2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2986fea23f8874b4c3d8a4c46ae91f644a29608eb2210eb519dffca75515b2f3"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.arm"
    file_type = "elf"
    first_seen = "2026-12-15 19:19:34"
  condition:
    hash.sha256(0, filesize) == "2986fea23f8874b4c3d8a4c46ae91f644a29608eb2210eb519dffca75515b2f3"
}
```

### Sample 36: `2b4c3c7977de27d2`

| Field | Value |
|---|---|
| SHA-256 | `2b4c3c7977de27d2dbd444eb77a31902506347854d7393e4d3ce758ac2fa0127` |
| Family label | `Mirai` |
| File name | `zersh4` |
| File type | `elf` |
| First seen | `2026-12-15 19:19:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be3a3d42579825eba2b6b55b2f30f030` |
| SHA-1 | `05f477be1dcb1301d69ac6fa02c40e52afe77b32` |
| SHA-256 | `2b4c3c7977de27d2dbd444eb77a31902506347854d7393e4d3ce758ac2fa0127` |
| SHA3-384 | `9eb5a90cc15b8f52ae7d380f47700bfc53d2129fa891245d8d0f8a98cbdb4f42dc91ac47bd11d13cb263ee82f90b684e` |
| TLSH | `T197D3C062CAB45E65D07A1670B0F5CF395F23E57081472EBB98EAC95A9083FC8704D7B8` |
| SSDEEP | `3072:vyPBdbLxcix06GI+hgX6OXygrubW0np4rwnnAM721JMPo:4db9VxAISgKOXy3bz0wAM721JK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_2b4c3c79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b4c3c7977de27d2dbd444eb77a31902506347854d7393e4d3ce758ac2fa0127"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:19:32"
  condition:
    hash.sha256(0, filesize) == "2b4c3c7977de27d2dbd444eb77a31902506347854d7393e4d3ce758ac2fa0127"
}
```

### Sample 37: `e39c25a34c9e91cf`

| Field | Value |
|---|---|
| SHA-256 | `e39c25a34c9e91cf5263b61cc8c524b30050b7d8d9fcdb40b8ce6b687374cc6a` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-15 19:19:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3316ff14b13ff2152df78888d914a16e` |
| SHA-1 | `8a2d33426eb70f883c33fb641ef064b2eae2d0e9` |
| SHA-256 | `e39c25a34c9e91cf5263b61cc8c524b30050b7d8d9fcdb40b8ce6b687374cc6a` |
| SHA3-384 | `005e22a942c69ddaf5beb4e030e41f1f82f9cd0837a82353793adf5550db071676a43e1a711313e6f9951b8327ee0e88` |
| TLSH | `T137F32B45B9419A22C6C625B7FB1E43CD3B2713B8D3EA72039E196F14778B86B0E3B541` |
| TELFHASH | `t1f181116aea4c0abc37d140d482fe513aebe5369c93253497965dea2f2e538c1f129c13` |
| SSDEEP | `3072:fbboomahasxXGgVzzAS91ZT96aZpIzAloqBiwSWqrMMEYvqwwfEXhbJME:fbfVasxXGgVzzr9/T91Mkg4q4MzvqwzV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_e39c25a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e39c25a34c9e91cf5263b61cc8c524b30050b7d8d9fcdb40b8ce6b687374cc6a"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-15 19:19:29"
  condition:
    hash.sha256(0, filesize) == "e39c25a34c9e91cf5263b61cc8c524b30050b7d8d9fcdb40b8ce6b687374cc6a"
}
```

### Sample 38: `6e02f5d597623a0c`

| Field | Value |
|---|---|
| SHA-256 | `6e02f5d597623a0c27f3cc934e8013ac666b105d2716b97429703f1e77d10512` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-15 19:18:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ae92b64af14102512f28ed31b5527247` |
| SHA-1 | `060fd4841489b97f5019c64bb9b5586decac9527` |
| SHA-256 | `6e02f5d597623a0c27f3cc934e8013ac666b105d2716b97429703f1e77d10512` |
| SHA3-384 | `2600a2ee927e05bfed8d72467745b6f55b2a7250ddcd73fd31945ceaa7750817c472a34030461121e6958d60a0c3c212` |
| TLSH | `T1C9F35C227C7A5D1BC8D4A4BA12E38331F5F6638520BCDA1D7DB10E8DEB6461032677B9` |
| SSDEEP | `3072:0cHGDIVaKpRlYC54TSZVZ1r/q6NwSne7M72lfcc2e:dpAKpfYC5YUV7zySe7M72lkLe` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_6e02f5d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e02f5d597623a0c27f3cc934e8013ac666b105d2716b97429703f1e77d10512"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:18:34"
  condition:
    hash.sha256(0, filesize) == "6e02f5d597623a0c27f3cc934e8013ac666b105d2716b97429703f1e77d10512"
}
```

### Sample 39: `14c06e632c3e3e0f`

| Field | Value |
|---|---|
| SHA-256 | `14c06e632c3e3e0f6c5b9bf5f83b571530deb908037ba797f54b6b9d83be2071` |
| Family label | `Mirai` |
| File name | `jklarm7` |
| File type | `elf` |
| First seen | `2026-12-15 19:18:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c84f30aafb3b1ee20f968e0f9c0a08f` |
| SHA-1 | `1b825a8d7853cbd5c80beae993ce32601eb0e76d` |
| SHA-256 | `14c06e632c3e3e0f6c5b9bf5f83b571530deb908037ba797f54b6b9d83be2071` |
| SHA3-384 | `6396b81d3fc5bb8ad4005b6acd58b4c1a58742edc33bf63fafed066112f0f4c30e509815b607941d3d87faf9322ff1c2` |
| TLSH | `T1FD04294ABD819F11D5C526BBFE5E528D33531BB8E2EA71129E246F2463CB81B0F3B501` |
| TELFHASH | `t15fc01221cd46a99ca345084488f27b1be590d577665014a161459e55faa3cd18095e03` |
| SSDEEP | `3072:yrt0z84P2OgeSSIY5zB2oyUiT3XX0FJuWJBxU3HaQ5Moh97kAVowUJz18M720aZX:yrGz3PWeSSIYpB2oyioSMHaQ5Mohpk2P` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_039_14c06e63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14c06e632c3e3e0f6c5b9bf5f83b571530deb908037ba797f54b6b9d83be2071"
    family = "Mirai"
    file_name = "jklarm7"
    file_type = "elf"
    first_seen = "2026-12-15 19:18:32"
  condition:
    hash.sha256(0, filesize) == "14c06e632c3e3e0f6c5b9bf5f83b571530deb908037ba797f54b6b9d83be2071"
}
```

### Sample 40: `f3c06ac7710fde42`

| Field | Value |
|---|---|
| SHA-256 | `f3c06ac7710fde427d62f0b811955ee6103f7110e7c42a3feca59fd95a8e3f25` |
| Family label | `unknown` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-15 19:18:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41952e700e36c3ba9d75b4db29a9c297` |
| SHA-1 | `70e184605513831b9322e1dfe946774491846e61` |
| SHA-256 | `f3c06ac7710fde427d62f0b811955ee6103f7110e7c42a3feca59fd95a8e3f25` |
| SHA3-384 | `a034913b6f01c7f0eaa60fea6bd974b5e3c0c7293d978ca32ba774802fe269569bbfb0ef5f7f3547ee9a4ab300bb90c1` |
| TLSH | `T125661897B8D24982C4E43A37BCBE81C433631EB99B8652566D05FE383EBE1D90E35714` |
| TELFHASH | `t161d05e598f4d27ccebd054e0445c02294ac47efc1350bf899e9e268a0a165cb309b454` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Va+/YOaI7wNQLQuuUDoFCHysvXJdewVbYdBRplEg5Eq:8+o2jzDdBbYdBRBEq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_f3c06ac7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3c06ac7710fde427d62f0b811955ee6103f7110e7c42a3feca59fd95a8e3f25"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-15 19:18:23"
  condition:
    hash.sha256(0, filesize) == "f3c06ac7710fde427d62f0b811955ee6103f7110e7c42a3feca59fd95a8e3f25"
}
```

### Sample 41: `56b9bbaad1cf9acd`

| Field | Value |
|---|---|
| SHA-256 | `56b9bbaad1cf9acd27b821e1cae7cea88810a50b9147179ab216a9626e54a201` |
| Family label | `unknown` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-15 19:17:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16bb958713eac895b3fa3541d8cef380` |
| SHA-1 | `976e25aef1ba762744bc8d2a45d9ab670eb0e1fb` |
| SHA-256 | `56b9bbaad1cf9acd27b821e1cae7cea88810a50b9147179ab216a9626e54a201` |
| SHA3-384 | `4059bd6c2543f084458e2347f1e6d58dc129b75ba8a094fc5c4f76bf749a02a99ecf416790f0ae6b118310000320d53f` |
| TLSH | `T156853368F2C92B5B6CB3CDFC490CD9625F5AA808EA4BA061E081FD94D4F3540DD63A77` |
| SSDEEP | `24576:ir9gZ/vAxjFjCUzznlq4rOri3GwfSKVkFZPE8nFJPNCLuzc2uWzIranSkvTo0llU:ixegCUzznUsdfbSZVnFJF9EdOSkvUOh0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_56b9bbaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56b9bbaad1cf9acd27b821e1cae7cea88810a50b9147179ab216a9626e54a201"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:38"
  condition:
    hash.sha256(0, filesize) == "56b9bbaad1cf9acd27b821e1cae7cea88810a50b9147179ab216a9626e54a201"
}
```

### Sample 42: `d6c4f11dd924cad1`

| Field | Value |
|---|---|
| SHA-256 | `d6c4f11dd924cad1223f0442f655c59ee8fb2b14f496ebc1272a6f65131bd61d` |
| Family label | `unknown` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-15 19:17:35` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76825f06d47598d3c5739f4d32139fcd` |
| SHA-1 | `62bdc6666cced7d597bb7b30cb2f180a828c3435` |
| SHA-256 | `d6c4f11dd924cad1223f0442f655c59ee8fb2b14f496ebc1272a6f65131bd61d` |
| SHA3-384 | `25c49207088fe728a6e3375ba6f86298f2b03b88f26d60b18fc8024741462f195deccb4f150853edeac1f3bd19f52129` |
| TLSH | `T1E9566C0AFD24CB65C2A403B689F802891371AD03AFC74717A235F77CBCB66D4EE46695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:4ECQ2yQNWrdQ5Xg8Mjx3Q9nnyaGjIZLMEwS8p1EqEG/Eg5En:/j2PNg8Mjx0nnN5PgEn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_d6c4f11d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c4f11dd924cad1223f0442f655c59ee8fb2b14f496ebc1272a6f65131bd61d"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:35"
  condition:
    hash.sha256(0, filesize) == "d6c4f11dd924cad1223f0442f655c59ee8fb2b14f496ebc1272a6f65131bd61d"
}
```

### Sample 43: `4eec8cba0b4ec3ba`

| Field | Value |
|---|---|
| SHA-256 | `4eec8cba0b4ec3bac9f222ad9f23e73d29a5983cfc17b674786fb89be8f541f2` |
| Family label | `Mirai` |
| File name | `splsh4` |
| File type | `elf` |
| First seen | `2026-12-15 19:17:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad9b7984302e17628f0a0a29391e8127` |
| SHA-1 | `9a8e0546165d518672e9bc953416d73619179471` |
| SHA-256 | `4eec8cba0b4ec3bac9f222ad9f23e73d29a5983cfc17b674786fb89be8f541f2` |
| SHA3-384 | `65843684f77cc61e340e1c7660e9e738bd384f5aab1ceb1a4e19dab46a980fd737acb11fa5467e38f01e39732ffb8313` |
| TLSH | `T104E3B073CBB41D98D0681674B5F5DF394F239264414B2FB698F9C62A5043E88B18E7F8` |
| SSDEEP | `3072:68n9SY4cmk0rFUCM1OcVhBUSQxZqolkXNM72YfMJP:Hn9SXhka/M8+BUl9yNM72YfA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_4eec8cba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4eec8cba0b4ec3bac9f222ad9f23e73d29a5983cfc17b674786fb89be8f541f2"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:32"
  condition:
    hash.sha256(0, filesize) == "4eec8cba0b4ec3bac9f222ad9f23e73d29a5983cfc17b674786fb89be8f541f2"
}
```

### Sample 44: `eccec7f9be121161`

| Field | Value |
|---|---|
| SHA-256 | `eccec7f9be121161bed0b90439453260c5703295340d6dfda2f6982f1a6fb6c2` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.mpsl` |
| File type | `elf` |
| First seen | `2026-12-15 19:17:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c1074bda59b2188bb790f20d2d627eb` |
| SHA-1 | `b6cc576ca81fe862eeb14be064b621d0b2efaadd` |
| SHA-256 | `eccec7f9be121161bed0b90439453260c5703295340d6dfda2f6982f1a6fb6c2` |
| SHA3-384 | `af4c4e1117d09f192968fbc1c6df62360333fae341b75291e5b92dfa5532eec77cc96eeb48acb986bb0eb648b6e3cefe` |
| TLSH | `T158B3920A7F600EF7EC9BDC374AAA1B4924DD641A21997F75B930D818F24B25F15E38B0` |
| SSDEEP | `1536:wSddy9FcvHc2cAd883zaJ12QbuXdte/16oDZJUybbbr8:Hddy9FcvHc2FhDu12wSoD4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_eccec7f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eccec7f9be121161bed0b90439453260c5703295340d6dfda2f6982f1a6fb6c2"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.mpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:30"
  condition:
    hash.sha256(0, filesize) == "eccec7f9be121161bed0b90439453260c5703295340d6dfda2f6982f1a6fb6c2"
}
```

### Sample 45: `90c14e59de819cd4`

| Field | Value |
|---|---|
| SHA-256 | `90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5` |
| Family label | `unknown` |
| File name | `90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5` |
| File type | `elf` |
| First seen | `2026-12-15 19:17:16` |
| Reporter | `anonymous` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `552c9aa41da38aeb9e51bc14df9c9b4c` |
| SHA-1 | `81209da96c97e4e73592e52a117813c8326440d0` |
| SHA-256 | `90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5` |
| SHA3-384 | `927edbb11b3d6eabaddbe576a9b3a226d7f22bb489e958dcf870e67fca5b4c376b48eb64cb575ad2c11aeacdb459df62` |
| TLSH | `T16F64239E94F7E22EDFCEA330CC46B1763F6865F10625D0445815EFEA450DA29E8C60B7` |
| SSDEEP | `6144:5c0AEBzuoh/RUY3V8s0PlBIFSsdggoU16qxhb4KdUUAtVUvt84bq:Kti1h/RUuKbtngWyS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_90c14e59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5"
    family = "unknown"
    file_name = "90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:16"
  condition:
    hash.sha256(0, filesize) == "90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5"
}
```

### Sample 46: `80fa0349c7974208`

| Field | Value |
|---|---|
| SHA-256 | `80fa0349c797420820813923b493e676f59049845ffa01ad89baa604fb222695` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.x86` |
| File type | `elf` |
| First seen | `2026-12-15 19:16:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3eb946ccff58e6dd836febad0e7a8aea` |
| SHA-1 | `d066f7252cb5c911e2ae337973fce4cca2b1cae6` |
| SHA-256 | `80fa0349c797420820813923b493e676f59049845ffa01ad89baa604fb222695` |
| SHA3-384 | `509de55b653c8a5f873ea29a2c4a5179e6ebba212ebf8929cbf3e3cbdfe09331a7b442b0f2c0749efd3d542699a7ee1a` |
| TLSH | `T1B67329C9B593F9F5EC000A392137EB719EB7F23B6128D98BD3D96B23A940742940225D` |
| TELFHASH | `t1c2110eb81e320898a7d09d53f21eabb06d5cf7771060b6a709f22939654289187bfc3c` |
| SSDEEP | `1536:ozgDIL3LiBdLYlaFAYRdvpyT7ZRDTPZE+pWc6q18HI0p4WsY44BxFEngdfDfF:ozgDS3LiBdLYuAyFYvZRnZE+pWcLCHIg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_80fa0349
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80fa0349c797420820813923b493e676f59049845ffa01ad89baa604fb222695"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.x86"
    file_type = "elf"
    first_seen = "2026-12-15 19:16:31"
  condition:
    hash.sha256(0, filesize) == "80fa0349c797420820813923b493e676f59049845ffa01ad89baa604fb222695"
}
```

### Sample 47: `8ac50b76ca3e4e47`

| Field | Value |
|---|---|
| SHA-256 | `8ac50b76ca3e4e47eb81b09b3bad8e938cc308f1e6d73e7de800459e47bd35d2` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-15 19:16:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e886b851bfee723f6097d41781819480` |
| SHA-1 | `53afb6d356592e2bc2b3a764d0bf2b6cd9b1bc27` |
| SHA-256 | `8ac50b76ca3e4e47eb81b09b3bad8e938cc308f1e6d73e7de800459e47bd35d2` |
| SHA3-384 | `aaa56c38f3fca3f16a47e3464a527012282c3b5f63b65ce0db91abd372ca05f2a29f0d345361b5e9ea6c8de4916ff6c0` |
| TLSH | `T161663A42FA482FD5C924493385F34E612762AD546B319B83E704F2BFACB63460F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:qGNUdBn9+BwO/SjvdEEbTD8MD76F4/2MyTnHRRfo15kMxiE35Eo:lNUdBnABwOqj1EEbTDmnfbMNEo` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_047_8ac50b76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ac50b76ca3e4e47eb81b09b3bad8e938cc308f1e6d73e7de800459e47bd35d2"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-15 19:16:25"
  condition:
    hash.sha256(0, filesize) == "8ac50b76ca3e4e47eb81b09b3bad8e938cc308f1e6d73e7de800459e47bd35d2"
}
```

### Sample 48: `b5c0d3a4735e11a6`

| Field | Value |
|---|---|
| SHA-256 | `b5c0d3a4735e11a61fa494d8c67ac2dcf75ad668f14d349f30c9e29fddb16c6d` |
| Family label | `unknown` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-15 19:15:41` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3803d820864e22db854b3b8e5ed2b97` |
| SHA-1 | `5c0a6865e4e49a8af3d69667702105b0af319f58` |
| SHA-256 | `b5c0d3a4735e11a61fa494d8c67ac2dcf75ad668f14d349f30c9e29fddb16c6d` |
| SHA3-384 | `cc442f1c311ab5ac80c2676dc42d7fc028aa5ebeba0e390f9534f298096e07b916b1a6b67317f4ebdcad9a935a285e38` |
| TLSH | `T12095339BF2202C5B17DFF3B3DFFAF72688A46498D01BA0501552853449A0EE732D5AB7` |
| TELFHASH | `t1b7b0013f076922da777aa95640592117271c0630986a806664e192dd52db3b7c1b1430` |
| SSDEEP | `49152:pjW4PhSjIy5VdFlfUAA69EpVqhAWOwTOVPZBAbe:vSjIgFlxO8+QKZube` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_b5c0d3a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5c0d3a4735e11a61fa494d8c67ac2dcf75ad668f14d349f30c9e29fddb16c6d"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:41"
  condition:
    hash.sha256(0, filesize) == "b5c0d3a4735e11a61fa494d8c67ac2dcf75ad668f14d349f30c9e29fddb16c6d"
}
```

### Sample 49: `b75c29fba3313c1d`

| Field | Value |
|---|---|
| SHA-256 | `b75c29fba3313c1d230ee719d922a8ffe8678ff335891322aa5bc772fe5491a7` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-15 19:15:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2da7ec26c3b2bb87357670eddb2de48f` |
| SHA-1 | `de84d833a5996528c56cb780eaa8e6fa4445c78e` |
| SHA-256 | `b75c29fba3313c1d230ee719d922a8ffe8678ff335891322aa5bc772fe5491a7` |
| SHA3-384 | `6b0ee30fdbb8f98e609d008d6cdd8ba9f20ef65dd63db9e0a37efe0fa27e45f0df27867687d4862823abc56d7b11ad29` |
| TLSH | `T12D953322D0B0E1B1F48C547737F0BE2C3E4292771F919AA8316F0EA559C395C87DDA8A` |
| SSDEEP | `49152:kE28Xm4woOlMWRHTz8UE4OTegN+fdvSLvzHAR/3:/XwBdX8OwIfdKL7E3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_b75c29fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b75c29fba3313c1d230ee719d922a8ffe8678ff335891322aa5bc772fe5491a7"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:38"
  condition:
    hash.sha256(0, filesize) == "b75c29fba3313c1d230ee719d922a8ffe8678ff335891322aa5bc772fe5491a7"
}
```

### Sample 50: `ad53a8de6fc2840f`

| Field | Value |
|---|---|
| SHA-256 | `ad53a8de6fc2840f270b8950f808405b7417366d4f619b95fd9736a9d1c68f40` |
| Family label | `Mirai` |
| File name | `zermips` |
| File type | `elf` |
| First seen | `2026-12-15 19:15:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9727a04e6f1dfb76dd98fc99524d16a4` |
| SHA-1 | `306fee4a4021cc90aabbb96928195ce3ecde9daa` |
| SHA-256 | `ad53a8de6fc2840f270b8950f808405b7417366d4f619b95fd9736a9d1c68f40` |
| SHA3-384 | `d8a716cc3e44a491c51df9c9aa84a75189ec030ba42cba47ee71ade3f5489a79dfc44e931b1a9651cb6670ac1321f25e` |
| TLSH | `T19714F81E7E319F7DF76982348BB78B21975923D227E1C641E1ACE9011E2034D645FFA8` |
| TELFHASH | `t136319c18097813f0a7754c995aedfb7ad56030ef5b262e3b8e01a9aa67bdc825d00c1c` |
| SSDEEP | `6144:9l4XqJzq5Py6QRmYlyqkf/SArQ8M720cNb:9l4XqJm5PyXkfquFb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_ad53a8de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad53a8de6fc2840f270b8950f808405b7417366d4f619b95fd9736a9d1c68f40"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:35"
  condition:
    hash.sha256(0, filesize) == "ad53a8de6fc2840f270b8950f808405b7417366d4f619b95fd9736a9d1c68f40"
}
```

### Sample 51: `500c84c2c4d0aa63`

| Field | Value |
|---|---|
| SHA-256 | `500c84c2c4d0aa630aa8a29006c6fe671fa75ff02eeba11ceb7a988d89b45e75` |
| Family label | `Mirai` |
| File name | `splmpsl` |
| File type | `elf` |
| First seen | `2026-12-15 19:15:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc012622e43c4577ad39cc2e60078550` |
| SHA-1 | `3e74d7f7c074fa519c24e052260d0369c0232bf4` |
| SHA-256 | `500c84c2c4d0aa630aa8a29006c6fe671fa75ff02eeba11ceb7a988d89b45e75` |
| SHA3-384 | `57ff4ca188330cabe1ffd04fbedaa6f366ebb856bc59215097044786d9c86345abfac6ccda89a4bda0545798b39d7ea4` |
| TLSH | `T15014170ABB214FFBD86FCC3742B80B46258C554222A83B797674D918F64B64F5EE3874` |
| SSDEEP | `3072:eMJ6OyjcASWAFr3PtP9w1Xf40zss7sdJM72gDM8c:VVyjcAb8r3ZsHstJM72gDlc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_500c84c2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "500c84c2c4d0aa630aa8a29006c6fe671fa75ff02eeba11ceb7a988d89b45e75"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:33"
  condition:
    hash.sha256(0, filesize) == "500c84c2c4d0aa630aa8a29006c6fe671fa75ff02eeba11ceb7a988d89b45e75"
}
```

### Sample 52: `24a55684e605cd97`

| Field | Value |
|---|---|
| SHA-256 | `24a55684e605cd97826d70600367e0116c6e492b9b8e5d8fc1f60b5abbeb45f6` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-15 19:14:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c110433a579d7eda52b5ee704d762b6a` |
| SHA-1 | `239116a27f09a1316a99831bac4e852deb9a03b8` |
| SHA-256 | `24a55684e605cd97826d70600367e0116c6e492b9b8e5d8fc1f60b5abbeb45f6` |
| SHA3-384 | `5fd892a2e30b1fd11d30c988575b7f437099d166ea78b5ff8c05b50395f4e513f2fba1c28087cb7c23448ccef5b390ef` |
| TLSH | `T18ED37E8AE6C7D1FAF84A05723067B3775631B1370126DA83E3F4ED36EC21A01951AB6D` |
| TELFHASH | `t18b4146bbbe765aedb7c09801c7cb2b00de29e17b390535b505f116c430fa552a16bc75` |
| SSDEEP | `3072:Z4yZNoOnq5wMbvGz6e7/ERQ8k56a7GUQsVUM72mhy:fZqOnqVw7/t8noUM72mhy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_24a55684
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24a55684e605cd97826d70600367e0116c6e492b9b8e5d8fc1f60b5abbeb45f6"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-15 19:14:33"
  condition:
    hash.sha256(0, filesize) == "24a55684e605cd97826d70600367e0116c6e492b9b8e5d8fc1f60b5abbeb45f6"
}
```

### Sample 53: `c9f9fb049044afd9`

| Field | Value |
|---|---|
| SHA-256 | `c9f9fb049044afd9fc7ab77bdb2a66511badf7daefc05778e68ac8b1f107aa4c` |
| Family label | `Mirai` |
| File name | `nklmips` |
| File type | `elf` |
| First seen | `2026-12-15 19:14:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47f04cae8554c8ba1e2cfe2cbb6084d4` |
| SHA-1 | `38e4b2539026cecdc8fd2441dc74791431952ce3` |
| SHA-256 | `c9f9fb049044afd9fc7ab77bdb2a66511badf7daefc05778e68ac8b1f107aa4c` |
| SHA3-384 | `a6dd761ac4692f6b5a2151bfb357903155d0eb18b7704af41de2b8a76b98db6ba862c589103477f97451aba31f7d5350` |
| TLSH | `T17C14F81E7E319F7DF76986348BB78B21975923D227E1C681D1ACE9001E2034D646FFA8` |
| TELFHASH | `t13731ae18097813f0a7754c9d5aedfb76d56030ef5b262e3b8e01adaa67bdc825d00c1c` |
| SSDEEP | `3072:g05l1K2I6DAQFxlG/TlyqQXOi7xmZWRLebM720cM4v:gIljFxlGblyqQ+i74URibM720c9v` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_c9f9fb04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9f9fb049044afd9fc7ab77bdb2a66511badf7daefc05778e68ac8b1f107aa4c"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-15 19:14:30"
  condition:
    hash.sha256(0, filesize) == "c9f9fb049044afd9fc7ab77bdb2a66511badf7daefc05778e68ac8b1f107aa4c"
}
```

### Sample 54: `4467475b48b0a791`

| Field | Value |
|---|---|
| SHA-256 | `4467475b48b0a791d6418463bd3171871f59b8ea8a1cfed6dbaa947b31716526` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-15 19:13:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e75e4b4b005e1d11f46de2c9caf8f59` |
| SHA-1 | `2fca7b875656e7b975b599dcc1cc129543b0110f` |
| SHA-256 | `4467475b48b0a791d6418463bd3171871f59b8ea8a1cfed6dbaa947b31716526` |
| SHA3-384 | `42165aff0a000b5ce6498347d5581d33e5f3b82339bd2b9bc2e4192e3c87d328d2b47e55064c51bcb8076ebe66f6bbd2` |
| TLSH | `T1A2043A4ABD819F21D5D525BBFE5E528D33231BB8E3EA71129D246B2423CB91B0F3B501` |
| TELFHASH | `t112c0123aca66d8a877656a50c6f73725b1c4d13b3a4529e1d0917c457f178927101f13` |
| SSDEEP | `3072:E7nMP86c1Z6GK7tjFiNFaPawgdEfDAatlwI+KgzmcWV+D1O8M72AUMqT:E7MU6c1Z6GHXY+kDAatlwI+Fmn+ZO8Mo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_4467475b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4467475b48b0a791d6418463bd3171871f59b8ea8a1cfed6dbaa947b31716526"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-15 19:13:33"
  condition:
    hash.sha256(0, filesize) == "4467475b48b0a791d6418463bd3171871f59b8ea8a1cfed6dbaa947b31716526"
}
```

### Sample 55: `9c3d6ab7504cd5cd`

| Field | Value |
|---|---|
| SHA-256 | `9c3d6ab7504cd5cd18dcdf5491fc17fde669fdea607826e7f9d4a37356539e29` |
| Family label | `Mirai` |
| File name | `splmips` |
| File type | `elf` |
| First seen | `2026-12-15 19:13:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a0054c45aef829a50dd65a20617899af` |
| SHA-1 | `b1cfad440cd97b88144cf797ed33c2830b91da28` |
| SHA-256 | `9c3d6ab7504cd5cd18dcdf5491fc17fde669fdea607826e7f9d4a37356539e29` |
| SHA3-384 | `cd01783f549b4260fca50d2a670f12981b068697410aa137748f8be5622b32e71499d417b3c0ee01f25c5b02d87f6b31` |
| TLSH | `T11A14D71E7E218F7DF768C6344BB78B31979923E626E1D641D2ACE5011E2034D681FFA8` |
| TELFHASH | `t17b318d5c497823e097711c9d5adefb37e16130df1a252d378e00a9a9ab6cd825d00c1c` |
| SSDEEP | `6144:zpQWVHKEO075mayJRCOlX7nV1/SolJfM72Efxe:NQo/yJt7Ke` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_9c3d6ab7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c3d6ab7504cd5cd18dcdf5491fc17fde669fdea607826e7f9d4a37356539e29"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-15 19:13:31"
  condition:
    hash.sha256(0, filesize) == "9c3d6ab7504cd5cd18dcdf5491fc17fde669fdea607826e7f9d4a37356539e29"
}
```

### Sample 56: `ff27cfd8b3f9b508`

| Field | Value |
|---|---|
| SHA-256 | `ff27cfd8b3f9b50879b284f7e78df2610622e6c09f47cbee39a62c9dce2d1d5c` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-15 19:13:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bd7b6304506a26eb7e06f9653fea3b2` |
| SHA-1 | `15d22bfaab055bcbe780a3ac4fa0fa2f0165f082` |
| SHA-256 | `ff27cfd8b3f9b50879b284f7e78df2610622e6c09f47cbee39a62c9dce2d1d5c` |
| SHA3-384 | `9f27cb601ed261a343b033061c7176bbed60976118a46f648b03d5f684a8ccee7d1e352dc6215a8e3945edaa743e01cf` |
| TLSH | `T1AEF38D41B7080993E1671DB0363F27E1D7FE9A9120F0A685755EFB8E8276E360189ECD` |
| SSDEEP | `3072:lecLE/8ybl5djUkfal/kDD9Zn8homYUFmYtuiM72k1MsV:l1ulblbdCl/kPDComY0r4iM72k1tV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_ff27cfd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff27cfd8b3f9b50879b284f7e78df2610622e6c09f47cbee39a62c9dce2d1d5c"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:13:28"
  condition:
    hash.sha256(0, filesize) == "ff27cfd8b3f9b50879b284f7e78df2610622e6c09f47cbee39a62c9dce2d1d5c"
}
```

### Sample 57: `f09a173d867775c1`

| Field | Value |
|---|---|
| SHA-256 | `f09a173d867775c1bd27f71744c8f8efd40d4696ae7019b15b0cc3da4fdaa1cb` |
| Family label | `unknown` |
| File name | `su9wyp.sh` |
| File type | `sh` |
| First seen | `2026-12-15 19:12:30` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0233a94d1f16708ab14599cdf2bfb16` |
| SHA-1 | `6e54542e96b0615223022e4ea635aa53bb6055d2` |
| SHA-256 | `f09a173d867775c1bd27f71744c8f8efd40d4696ae7019b15b0cc3da4fdaa1cb` |
| SHA3-384 | `d2837de796549dfa689f7a18478e989d4f4c30efe8598d945a797f82ace2e58558809cc4fe71a7427baaacce7b0fc5d0` |
| TLSH | `T192D1CDABB22AD83B3A5FD83637A099CD8503B4C33C11DD4DB54CAC50AF8B941B925738` |
| SSDEEP | `96:5Fin+uKBiqTamLrDCkxwqyWuIRJxQIpv8PpHnUgGIGBKuedMD1o+Y0Fv9xlGipcp:rin+uOBv8B3BWoMDCP09Ze` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_f09a173d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f09a173d867775c1bd27f71744c8f8efd40d4696ae7019b15b0cc3da4fdaa1cb"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:12:30"
  condition:
    hash.sha256(0, filesize) == "f09a173d867775c1bd27f71744c8f8efd40d4696ae7019b15b0cc3da4fdaa1cb"
}
```

### Sample 58: `203393111f9a49f0`

| Field | Value |
|---|---|
| SHA-256 | `203393111f9a49f07e9d13a7f8a760926ab94d6f391744575023fbd62be9154d` |
| Family label | `unknown` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-15 19:11:30` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e6959c93fafc79f10053640bd8f4e99` |
| SHA-1 | `72495811660a5792bb4f52599bdb45ac4a636e6a` |
| SHA-256 | `203393111f9a49f07e9d13a7f8a760926ab94d6f391744575023fbd62be9154d` |
| SHA3-384 | `9249b538e8f83031468d116b99b5e0d042fe3b8eb9665d781af8e5e35cf7ed7c60edf3ed6280b9b364175a66f3b6fa1a` |
| TLSH | `T1F876E908AD853BEAC46C8B7494EEC95622B05D144AF1463621A0FFE9FC776797F0788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:BtIq/ToR7dEV/i25pwjCnrg2ZZ78FcjDrAnjJCCz5ZtLZbMkIFEg5EE:v/iA02Zzuh3YdEE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_20339311
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "203393111f9a49f07e9d13a7f8a760926ab94d6f391744575023fbd62be9154d"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-15 19:11:30"
  condition:
    hash.sha256(0, filesize) == "203393111f9a49f07e9d13a7f8a760926ab94d6f391744575023fbd62be9154d"
}
```

### Sample 59: `990534a0490bd2ee`

| Field | Value |
|---|---|
| SHA-256 | `990534a0490bd2ee185acebae553087c6c32146e480b751b93fb1988e72b1eab` |
| Family label | `Mirai` |
| File name | `s` |
| File type | `elf` |
| First seen | `2026-12-15 19:11:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04c3ebf2e138853a20918f26e8f25369` |
| SHA-1 | `de89babe66d41d86f5d1e0f2c9633b3b6bb4c471` |
| SHA-256 | `990534a0490bd2ee185acebae553087c6c32146e480b751b93fb1988e72b1eab` |
| SHA3-384 | `bfcda2de6ad5c3140eea54f195e4f30de228e8782e12505b9b82009305e551d398c6c02928c6d70fa92a160b4783eb69` |
| TLSH | `T10C05AD27BA64C078E456817427CFD262DBF0B07A1325BB9B27C266713E25CD17B1E326` |
| TELFHASH | `t123018f06b3b4fa1886955f02839ea93b0d9741e9418b32ca23eaff931c15f029a81c31` |
| SSDEEP | `24576:Jmsp5y9e+Dkv3tlPMKTxwgx2XNwD/4NNXc/E:qG3tl0Ax2yD/4NJc/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_990534a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "990534a0490bd2ee185acebae553087c6c32146e480b751b93fb1988e72b1eab"
    family = "Mirai"
    file_name = "s"
    file_type = "elf"
    first_seen = "2026-12-15 19:11:23"
  condition:
    hash.sha256(0, filesize) == "990534a0490bd2ee185acebae553087c6c32146e480b751b93fb1988e72b1eab"
}
```

### Sample 60: `520ed4148ae34ddf`

| Field | Value |
|---|---|
| SHA-256 | `520ed4148ae34ddf9bee4edf1660a89868b2bb4aa3259e113d7edf1c4318df28` |
| Family label | `Mirai` |
| File name | `s` |
| File type | `elf` |
| First seen | `2026-12-15 19:10:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6bb117b0e48b5152299fa839b993318` |
| SHA-1 | `8285ec86b9004b48fca549628e02a5ed033c9908` |
| SHA-256 | `520ed4148ae34ddf9bee4edf1660a89868b2bb4aa3259e113d7edf1c4318df28` |
| SHA3-384 | `98d56b298289b6c9ae1a97a58a90e7b90ebe2e6fbadf6dfaf57545347b2ca3390746e983eaee5d184e465f57965cc5da` |
| TLSH | `T1F36423478D9390CFE108D5FBCA8954564E934AFA43F87015BEB9685E6090CE0CF3A9BC` |
| SSDEEP | `6144:ImKjF0zsj3HTknApSzWjL8RQ7/ShKEK1LDgWACAYX4O1QugnM8nn:oZSAcWjIRQ+8LdDrACAYqugMEn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_520ed414
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "520ed4148ae34ddf9bee4edf1660a89868b2bb4aa3259e113d7edf1c4318df28"
    family = "Mirai"
    file_name = "s"
    file_type = "elf"
    first_seen = "2026-12-15 19:10:38"
  condition:
    hash.sha256(0, filesize) == "520ed4148ae34ddf9bee4edf1660a89868b2bb4aa3259e113d7edf1c4318df28"
}
```

### Sample 61: `84a026b7619d3e57`

| Field | Value |
|---|---|
| SHA-256 | `84a026b7619d3e573e31ada47568cebfb842cf39f0a1b71f7dbfc8b93d93f147` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-15 19:10:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fdaa157f0eabf6f5808886cae37b5c91` |
| SHA-1 | `6c669682060b22b4ad57fdf2a4fe1c362dfb418e` |
| SHA-256 | `84a026b7619d3e573e31ada47568cebfb842cf39f0a1b71f7dbfc8b93d93f147` |
| SHA3-384 | `3c846988cbff1431875e8f88bdbfe108b64ed37a38c7bf27b8a674e4cbc55a72d64b20e0006761427d9573e14353a86f` |
| TLSH | `T1F3F37CD6F000CD7EFC0AD77B41534A09B671A76571431B37A266BA93E83A2950C2FF85` |
| SSDEEP | `3072:jlLPSXDfzvv6Yi5G9V8g9RdZLKYIfmwJGRHjBgc2Uvn48hiscM72TiKr:jlbSXDfzvSYior9fZcSjBgRUvliscM7S` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_061_84a026b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84a026b7619d3e573e31ada47568cebfb842cf39f0a1b71f7dbfc8b93d93f147"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:10:35"
  condition:
    hash.sha256(0, filesize) == "84a026b7619d3e573e31ada47568cebfb842cf39f0a1b71f7dbfc8b93d93f147"
}
```

### Sample 62: `40e611972fc96288`

| Field | Value |
|---|---|
| SHA-256 | `40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5` |
| Family label | `unknown` |
| File name | `40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5` |
| File type | `sh` |
| First seen | `2026-12-15 19:09:55` |
| Reporter | `c2hunter` |
| Tags | `cowrie, honeypot, sh, wraith` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `037eba68cc2ee89020dcc3fdc7b2b085` |
| SHA-1 | `e6b65ebff555d048f4f2d8323456ac989c9c0598` |
| SHA-256 | `40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5` |
| SHA3-384 | `a91a9b6e3ca84e66cf38d906c8356459724ff6b04c17813ce799369dada8d22958583142e1d1cf88f2c69ad06e1c8a29` |
| TLSH | `T1E14113D3F5662035B25A983E5FCB6F445286094F8576B501B9CD78903F3CA29B938F28` |
| SSDEEP | `48:df/Z0lJMOz2+d8+eaje1MZhuzr/0fKH2CojJt26Y9JtYpXS5iQqQLsQq+irFyG:xKluOiodeGe2vu/oezgtAJ4SkTgsT+iD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_40e61197
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5"
    family = "unknown"
    file_name = "40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5"
    file_type = "sh"
    first_seen = "2026-12-15 19:09:55"
  condition:
    hash.sha256(0, filesize) == "40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5"
}
```

### Sample 63: `d47fa707685fbdf6`

| Field | Value |
|---|---|
| SHA-256 | `d47fa707685fbdf6de88dba410d4cac6d8957d788ed8d41b357e905b68a89451` |
| Family label | `Mirai` |
| File name | `jklmpsl` |
| File type | `elf` |
| First seen | `2026-12-15 19:09:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `079af24c1077f6d45598ab97ab332d95` |
| SHA-1 | `49dc664eea6b586f84a1c98a59a44523b833ab8e` |
| SHA-256 | `d47fa707685fbdf6de88dba410d4cac6d8957d788ed8d41b357e905b68a89451` |
| SHA3-384 | `4984d8f973e392605b63d494baa3c35a328f61873e502f82cc94c47d6b7e13f613125c85f4d58ee570e2882ceee28493` |
| TLSH | `T1FA14170ABB214FFBD86FCD3742B80B46258C551322A83B753674D918F64B64B5EE3874` |
| SSDEEP | `3072:O8J6eInaQWxUVzOPtMXuslf7zRvMho1oOM72gDMfkf:1FInaQsQzOWh5vMHOM72gDNf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_d47fa707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d47fa707685fbdf6de88dba410d4cac6d8957d788ed8d41b357e905b68a89451"
    family = "Mirai"
    file_name = "jklmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:09:34"
  condition:
    hash.sha256(0, filesize) == "d47fa707685fbdf6de88dba410d4cac6d8957d788ed8d41b357e905b68a89451"
}
```

### Sample 64: `58e62a378db5c83b`

| Field | Value |
|---|---|
| SHA-256 | `58e62a378db5c83bd5fb2d1641e1debec4242ace36c1cad56ec9e76ca2934039` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-15 19:09:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec49b2c9f5ee8d02070632a9dd846bc8` |
| SHA-1 | `50ae9571822e14bdd6b11acfe653f57d3adfebff` |
| SHA-256 | `58e62a378db5c83bd5fb2d1641e1debec4242ace36c1cad56ec9e76ca2934039` |
| SHA3-384 | `9a82e0000b44a46cc27fa0b413666b0f5fcbf513c7df0f4aeb03cdffc64c6b02b97431a353bc8a029a99842bc1efb1c9` |
| TLSH | `T145E33B45BD819A62C6C625BBFF1E438D372713B8D3EA72039E156F14378A86B0E3B541` |
| TELFHASH | `t1e6613267df4c2e9c9bd881e4c19a9129fbe835e917052853ca4dab5fde42cc33839813` |
| SSDEEP | `3072:posHKQLBu8lpkjHIF07ozd7ghcceY8rJlYjLuhTaM9:pos91DijOBqcW8rJALuVak` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_58e62a37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58e62a378db5c83bd5fb2d1641e1debec4242ace36c1cad56ec9e76ca2934039"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:09:32"
  condition:
    hash.sha256(0, filesize) == "58e62a378db5c83bd5fb2d1641e1debec4242ace36c1cad56ec9e76ca2934039"
}
```

### Sample 65: `0827f592181dd79c`

| Field | Value |
|---|---|
| SHA-256 | `0827f592181dd79c51e18806b59ace36276f8650a37988f91db623cbd3409d74` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-15 19:09:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `822a26af41447895cf80ab42d546c7b6` |
| SHA-1 | `07f452aae472cc2668698cf9200a3b62138c16c1` |
| SHA-256 | `0827f592181dd79c51e18806b59ace36276f8650a37988f91db623cbd3409d74` |
| SHA3-384 | `328c057e4e30da98591e70fa0294c74f79cc6d02445c324f0b37aa07a214bd8175957644078dfa514516bb34ded7cfd2` |
| TLSH | `T182F36CD6F001CD7EFC0FD77B41534A09F261A36271531A26B166BA93A87A1E44C2FF86` |
| SSDEEP | `3072:KSOlsS40DjfHf/5Yia9+8Aj6dJ/dKQPWw5Gx3jhAM2Uv3oMR18M72TBJN:KSO+S40DjfHfhYiaMjyJVxijhABUvF1e` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_0827f592
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0827f592181dd79c51e18806b59ace36276f8650a37988f91db623cbd3409d74"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:09:30"
  condition:
    hash.sha256(0, filesize) == "0827f592181dd79c51e18806b59ace36276f8650a37988f91db623cbd3409d74"
}
```

### Sample 66: `1bee6be9dfed462b`

| Field | Value |
|---|---|
| SHA-256 | `1bee6be9dfed462bda6de66d0c79846fd6137fbe25ba1870fcda9a9e272ddd55` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.arc` |
| File type | `elf` |
| First seen | `2026-12-15 19:08:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bdcd03edbf55e791d6203449e715f8ab` |
| SHA-1 | `8990e0af8f298c164567147187c1e8cdeeafb069` |
| SHA-256 | `1bee6be9dfed462bda6de66d0c79846fd6137fbe25ba1870fcda9a9e272ddd55` |
| SHA3-384 | `c0c805ca1c302b0fe30351fefacb5d6c62a2e6f55d153528c3e0740e0c6fd6802da4a0ba0c6d96a40d66041081fc34d9` |
| TLSH | `T15FE37BBA7546F668C9A202F0A5832BC9296305143F8EC0F23C87517BAF747CEA51DF56` |
| SSDEEP | `3072:sZkVjSIzsFtqghGhoKukOZnzik8MRJWQgOq:sZkV+IzqtkEi6nTq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_1bee6be9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1bee6be9dfed462bda6de66d0c79846fd6137fbe25ba1870fcda9a9e272ddd55"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.arc"
    file_type = "elf"
    first_seen = "2026-12-15 19:08:34"
  condition:
    hash.sha256(0, filesize) == "1bee6be9dfed462bda6de66d0c79846fd6137fbe25ba1870fcda9a9e272ddd55"
}
```

### Sample 67: `473e12fef90d8175`

| Field | Value |
|---|---|
| SHA-256 | `473e12fef90d8175e4c384347df2fc0a91ac8d8970adacffaa45e4c05a43cf11` |
| Family label | `Mirai` |
| File name | `zermpsl` |
| File type | `elf` |
| First seen | `2026-12-15 19:08:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81f3ecc7c7e36bf4ace5f0010b280193` |
| SHA-1 | `c37af10dacf6e8ceb1efec444f18387add087014` |
| SHA-256 | `473e12fef90d8175e4c384347df2fc0a91ac8d8970adacffaa45e4c05a43cf11` |
| SHA3-384 | `c6113966cdfdcc85a34efd7f84b32737d226a3ab21535fa78e11c8845156f1d241d0ff49fee722dc5f5ed163893bec87` |
| TLSH | `T17E14070ABB214FFBD86FCD3786F90B06258C555322A83B753674D918F64B24F4AE3864` |
| SSDEEP | `3072:lrK8aBBOHKnw/3PtzXPrMLSqtt8m855gkYzzM72QYMIU58:VaBUHT3FPrMu6255gzM72QYRQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_473e12fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "473e12fef90d8175e4c384347df2fc0a91ac8d8970adacffaa45e4c05a43cf11"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:08:32"
  condition:
    hash.sha256(0, filesize) == "473e12fef90d8175e4c384347df2fc0a91ac8d8970adacffaa45e4c05a43cf11"
}
```

### Sample 68: `a61b2ca05684e8b8`

| Field | Value |
|---|---|
| SHA-256 | `a61b2ca05684e8b80ea6521cc5b6336dc911a7e64b53673b8541355057062835` |
| Family label | `Mirai` |
| File name | `jklarm6` |
| File type | `elf` |
| First seen | `2026-12-15 19:07:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `363f27e1041e0a1951a706fe238a1429` |
| SHA-1 | `dea381fda61a103a6529986f25a19b7b28596e0d` |
| SHA-256 | `a61b2ca05684e8b80ea6521cc5b6336dc911a7e64b53673b8541355057062835` |
| SHA3-384 | `db67efb82117e3b8eb5bb7d3d4d9dfaf8a0ddc806217b4f79b0da1aae5bc8e9e6515332fa730de424c5b6ba4c8f56531` |
| TLSH | `T15AF33C5ABC919B12D5C125BBFE1E528D332317B8D3DE72129E246F24638B86B0F3B505` |
| TELFHASH | `t186c01292cc61597c6690400557fa5754d595f4ff070011c7458c18b54c238a2e011e43` |
| SSDEEP | `3072:axuwfDmNlDv8Owfqfv95Ntnt+bmvdAkn2eg+aC3nG91jjT3x8M720lM1:wuuCnDv8OwfqfvVAcmg2e/aoqjjd8M7u` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_a61b2ca0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a61b2ca05684e8b80ea6521cc5b6336dc911a7e64b53673b8541355057062835"
    family = "Mirai"
    file_name = "jklarm6"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:39"
  condition:
    hash.sha256(0, filesize) == "a61b2ca05684e8b80ea6521cc5b6336dc911a7e64b53673b8541355057062835"
}
```

### Sample 69: `b228bebecf34af17`

| Field | Value |
|---|---|
| SHA-256 | `b228bebecf34af1706ddbcf1fcf1e41319eb0802a32d1afeed7a811f3de5a839` |
| Family label | `Mirai` |
| File name | `sh4` |
| File type | `elf` |
| First seen | `2026-12-15 19:07:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c160861023b4647b94b3d907fa4c5604` |
| SHA-1 | `252ae5410750df3fdf2dbb1ae984abeda36ff22b` |
| SHA-256 | `b228bebecf34af1706ddbcf1fcf1e41319eb0802a32d1afeed7a811f3de5a839` |
| SHA3-384 | `064daffd9537dd0e15bc65740db5991b99dd737c5b464aa5fa56b92ce00e7f5d9481a82716177dd6604604f99085c5ac` |
| TLSH | `T1B0E3CF72C5B40E95E02816B4B0F4CF3A5F23A5A0414B3EF7A9E9D65A5083ED8B14D7B8` |
| SSDEEP | `3072:xzR6NuAYce90/DY9lkOgaoO5j34qZNEniM72RjMln:dR60AYZ9cIlBOOlpiiM72RjU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_b228bebe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b228bebecf34af1706ddbcf1fcf1e41319eb0802a32d1afeed7a811f3de5a839"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:36"
  condition:
    hash.sha256(0, filesize) == "b228bebecf34af1706ddbcf1fcf1e41319eb0802a32d1afeed7a811f3de5a839"
}
```

### Sample 70: `4fec04789585e89a`

| Field | Value |
|---|---|
| SHA-256 | `4fec04789585e89a24708540be78292919a2739c4cedf312d6c98f24b4cc8439` |
| Family label | `Mirai` |
| File name | `jklarm` |
| File type | `elf` |
| First seen | `2026-12-15 19:07:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83f650ca54ebeacabdbe8a69e6b7f133` |
| SHA-1 | `1f9bcda03803163672f894d84a26ade6e2091e36` |
| SHA-256 | `4fec04789585e89a24708540be78292919a2739c4cedf312d6c98f24b4cc8439` |
| SHA3-384 | `7366bc7a7c7138a266626380c5f5e9038c4171ffc345760d645427147b6db646f0d4947d63df9acd66eb6f80d718c608` |
| TLSH | `T162F32B45B9419A22C6C725BBFB1E43CD3B2713B8D3DA72039E195F24778B86B0E3A541` |
| TELFHASH | `t1e381203ea6541b7c77e580d482be523ee7d531aa93242493c64de72f6f438d1b12ac03` |
| SSDEEP | `3072:2zgh+1asxXGgVznPh5YNfJ2J5rn5Az3yWDazUHhCLRz+odVCYajASXXEhbUMC:2z6gasxXGgVznpWNRK9AO8cL8YPajAyd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_4fec0478
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4fec04789585e89a24708540be78292919a2739c4cedf312d6c98f24b4cc8439"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:34"
  condition:
    hash.sha256(0, filesize) == "4fec04789585e89a24708540be78292919a2739c4cedf312d6c98f24b4cc8439"
}
```

### Sample 71: `706602cc0c53fe73`

| Field | Value |
|---|---|
| SHA-256 | `706602cc0c53fe7319a1a3e5bfe598b809f743dc705bbe665579af0e9c2892f2` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-15 19:07:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cdc96cc129b46b5089e1950d2a145f0e` |
| SHA-1 | `2be81646e38207914bf53ec2b233540e60b4696f` |
| SHA-256 | `706602cc0c53fe7319a1a3e5bfe598b809f743dc705bbe665579af0e9c2892f2` |
| SHA3-384 | `f1f242fa9609c3c26616a979cd1a402cace4b2613b03dffa3a15bd75daec7c5a9c682c705dcf5c513095b7147b6c0066` |
| TLSH | `T1AFF37D0577190987E16B1DB03A3F27D2D3FE9AD020F0A689355EBB4D9272E361189ECD` |
| SSDEEP | `3072:6TgWVe3j3HOHLyq4T8fQIZEkgcC6R2gMxyM72CfMSO:0gWMzHwLH4fIZEEC6R2gAyM72CfjO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_706602cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "706602cc0c53fe7319a1a3e5bfe598b809f743dc705bbe665579af0e9c2892f2"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:32"
  condition:
    hash.sha256(0, filesize) == "706602cc0c53fe7319a1a3e5bfe598b809f743dc705bbe665579af0e9c2892f2"
}
```

### Sample 72: `55e0867fcc214d11`

| Field | Value |
|---|---|
| SHA-256 | `55e0867fcc214d114b1845edf1afaeb1c8aa520828d1352f9068cf64db2b3875` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-15 19:07:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `021d4808542357fb1055fe7799e0d376` |
| SHA-1 | `5d91e61dcddfc26c7065b37f81cc006b6bb7ab7c` |
| SHA-256 | `55e0867fcc214d114b1845edf1afaeb1c8aa520828d1352f9068cf64db2b3875` |
| SHA3-384 | `f368f6f9534245211f02a1914e9f5f61d5d195e23ccf6e8d2a9a980a617acdb52e6c6321f661a6144b7cde61dc4de2b3` |
| TLSH | `T12BF37CDAF001DE3EFC0AD77745670A19F261E3647083172AB157F997A83A1E8482EF85` |
| SSDEEP | `3072:Yqn8pKQNgfSbiRYiSIDeEd/a+uZW7tfaRi4QObrTxctl3M72IQWl:VQ3gfSbIYiEE/agGi4QSr4l3M72IQWl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_55e0867f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "55e0867fcc214d114b1845edf1afaeb1c8aa520828d1352f9068cf64db2b3875"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:29"
  condition:
    hash.sha256(0, filesize) == "55e0867fcc214d114b1845edf1afaeb1c8aa520828d1352f9068cf64db2b3875"
}
```

### Sample 73: `2991b72ade40a611`

| Field | Value |
|---|---|
| SHA-256 | `2991b72ade40a611056d9db02b0e18b2b152a134203dde638f3e045769213b26` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2026-12-15 19:06:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f637e246c8170beac0fdc2477c8811c5` |
| SHA-1 | `5d3ca7258ea398159735848839f41a13e6ced13e` |
| SHA-256 | `2991b72ade40a611056d9db02b0e18b2b152a134203dde638f3e045769213b26` |
| SHA3-384 | `fabba44c791f1a4fbbfc59eed319bc2b434ed5686b1a6200f5e77033de0ab25c6b676d9671ebb9d2f8b115c8b418df65` |
| TLSH | `T1F3E39E8BE7C7D0F5E80A0571653BE3735632A57A0022DA97D3B5AD32FC61B02891A77C` |
| TELFHASH | `t1cc5143b50e7a6acc73c0e902c64b6b60ee2ac13b7a80357d5a7213d431f6d12a375c76` |
| SSDEEP | `3072:lyOPYnXgEYUDK+cqFLoRqzlIRZKtHJ0mw4PdloX/5M72tHr:1PYnLXDJcGKzKtp0mVw5M72tHr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_2991b72a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2991b72ade40a611056d9db02b0e18b2b152a134203dde638f3e045769213b26"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-15 19:06:33"
  condition:
    hash.sha256(0, filesize) == "2991b72ade40a611056d9db02b0e18b2b152a134203dde638f3e045769213b26"
}
```

### Sample 74: `92de5ac9941e451e`

| Field | Value |
|---|---|
| SHA-256 | `92de5ac9941e451ea2b18d0405e1366d875eea3d7ad561f372924ca081ddd23e` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.i686` |
| File type | `elf` |
| First seen | `2026-12-15 19:06:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79c0f26379ef6e319ca7257883d56f9f` |
| SHA-1 | `55f3581c523acacf2b7b826d481382ff54c2ff10` |
| SHA-256 | `92de5ac9941e451ea2b18d0405e1366d875eea3d7ad561f372924ca081ddd23e` |
| SHA3-384 | `ff1755cd9eaefb3d34a5333d83f15a3fe7bd7dd7030f98dd2f8eb37dda2b4d1e428c541e0f7c79aabecc1d711d50af2e` |
| TLSH | `T113931B81F9CB45F6C907493450ABF33FCE32E47A413196ADEF89AF32DA77641911224A` |
| TELFHASH | `t1441123f9f47a09d4abd05407ea0d6b50ac0dfabf342035a109fb602039930a121b8d38` |
| SSDEEP | `1536:TaKf34IiumHSSmvJG0nfhrm/o8Pmefj6WYurlY1dwR8e+E:TaKDiumHS5vJG0nfAoImm6ql+dwR9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_92de5ac9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92de5ac9941e451ea2b18d0405e1366d875eea3d7ad561f372924ca081ddd23e"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.i686"
    file_type = "elf"
    first_seen = "2026-12-15 19:06:30"
  condition:
    hash.sha256(0, filesize) == "92de5ac9941e451ea2b18d0405e1366d875eea3d7ad561f372924ca081ddd23e"
}
```

### Sample 75: `45058aff329ab78d`

| Field | Value |
|---|---|
| SHA-256 | `45058aff329ab78dc04b7c6ee76c4fdff332c9be7609fcdabbf314437a767b03` |
| Family label | `Mirai` |
| File name | `nklspc` |
| File type | `elf` |
| First seen | `2026-12-15 19:05:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8222cf25bb065efd8d020a3092edf721` |
| SHA-1 | `195236eb1ede01907db3fca753415d9ef3ab1b86` |
| SHA-256 | `45058aff329ab78dc04b7c6ee76c4fdff332c9be7609fcdabbf314437a767b03` |
| SHA3-384 | `c1327aae63eb97c200bd0abd3a28823f50c427be4ac9f3674f2002180ee75a9d77f4a96b5c85d0630a1c64d51fec573a` |
| TLSH | `T184F37D217C790D2BC8C464BA62F78331F2B6638924B8C61EBDE10D9CEF6525032576F9` |
| SSDEEP | `3072:v0lJss9xySX7hLjaRz1xg4hKmevsjpM72fKtpH:vTsRlLjuzqmekjpM72fKTH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_45058aff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45058aff329ab78dc04b7c6ee76c4fdff332c9be7609fcdabbf314437a767b03"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:40"
  condition:
    hash.sha256(0, filesize) == "45058aff329ab78dc04b7c6ee76c4fdff332c9be7609fcdabbf314437a767b03"
}
```

### Sample 76: `70ca1492e3056589`

| Field | Value |
|---|---|
| SHA-256 | `70ca1492e305658937707d99ed44a74140024edd551a229fcea97ede5de540d7` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-15 19:05:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c1a7b1d7bbafb30f8ec68a6ab58b19e` |
| SHA-1 | `ffcbf44a26a8bf0bac22bdcf73d515c5e9b81760` |
| SHA-256 | `70ca1492e305658937707d99ed44a74140024edd551a229fcea97ede5de540d7` |
| SHA3-384 | `0471fb01dadec74231970bbe384cecdcca812be4884a5f357ce953806d72d50145f140346d8987487e2da9ac9cee7a43` |
| TLSH | `T117F35C227C7A6D1BC8D464BA12E78331F1F1138920B8DA1D7DA20E8DEF6565032677B9` |
| SSDEEP | `3072:e8SRyCTNPoi5Ij1Rhduqk/KNwi9MM72l+cMz:e8q1oi5Ybhdryi9MM72l+xz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_70ca1492
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70ca1492e305658937707d99ed44a74140024edd551a229fcea97ede5de540d7"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:37"
  condition:
    hash.sha256(0, filesize) == "70ca1492e305658937707d99ed44a74140024edd551a229fcea97ede5de540d7"
}
```

### Sample 77: `841bececcbf67970`

| Field | Value |
|---|---|
| SHA-256 | `841bececcbf6797007e6d41a788d1944ae128fffa1b5202686b58ee01ecf8467` |
| Family label | `VisionBot` |
| File name | `11` |
| File type | `elf` |
| First seen | `2026-12-15 19:05:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8fc7ff07b5e1699ac25311a8e81ffd3f` |
| SHA-1 | `8ea66892619128f9012520721c2e1f4870b5ef26` |
| SHA-256 | `841bececcbf6797007e6d41a788d1944ae128fffa1b5202686b58ee01ecf8467` |
| SHA3-384 | `417bd6e70c989aafa9e060b65c58a639bdbdfc6b127794ae064bc0c779bbb9549b966c254e3b9b98ec06cc4e55bb087f` |
| TLSH | `T1B5666C81FB489126DA4B0A7248630F64B3616D42C2F4C9AF8309F76F49B16F7694FED4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:e0mFfi34OOmIE7yO2jVmTcgXENkMpnEjEH:UfioFXE7R2jVmFxMpnfH` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_077_841becec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "841bececcbf6797007e6d41a788d1944ae128fffa1b5202686b58ee01ecf8467"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:34"
  condition:
    hash.sha256(0, filesize) == "841bececcbf6797007e6d41a788d1944ae128fffa1b5202686b58ee01ecf8467"
}
```

### Sample 78: `d6c7fc4b8519b303`

| Field | Value |
|---|---|
| SHA-256 | `d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032` |
| Family label | `unknown` |
| File name | `d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032` |
| File type | `exe` |
| First seen | `2026-12-15 19:05:22` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, exe, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `440eafe937bb47d5cfc4266e9be48fac` |
| SHA-1 | `935f7bafcba5f389dd6fefe44874b92a6062aec6` |
| SHA-256 | `d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032` |
| SHA3-384 | `332a0758dec2445fd39f2c6b7b6d3fab350dafefd39417b992c6e035fe9813a5ee5124afe8b2d3b13753f953cf9c5d58` |
| IMPHASH | `94d284b3fc5bd96047331163bf5df24e` |
| TLSH | `T190D3AF12B5D2807BE053407349B29B7E677FFE3107212943A3FC5E1A9AF5AF0A616247` |
| SSDEEP | `3072:0BdyulNPG31dAlbUTTMSvOGJt0+lncNr/X6:GyEhG31dAU/KGY+lnw/X` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_d6c7fc4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032"
    family = "unknown"
    file_name = "d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032"
    file_type = "exe"
    first_seen = "2026-12-15 19:05:22"
  condition:
    hash.sha256(0, filesize) == "d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032"
}
```

### Sample 79: `7f71ee3aa3861cae`

| Field | Value |
|---|---|
| SHA-256 | `7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430` |
| Family label | `unknown` |
| File name | `7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430` |
| File type | `elf` |
| First seen | `2026-12-15 19:05:17` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, elf, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b05d392845da90823612cd288fc24a0` |
| SHA-1 | `7a5872dfe28739fec99da2c9e5356df7ed2de2df` |
| SHA-256 | `7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430` |
| SHA3-384 | `94bc8fb9c7d736e3b9913b58bf7f5bee7f867896431ba9d534c191572fe3bfa4bb86a986f276a8db3150f7225d329147` |
| TLSH | `T152F6D64F3B796B86C104DDFD50A55B55DE2D35EB2178AEF62980CAF80F01DE8F820869` |
| TELFHASH | `t1f201bd098e3c17d998e35d209c1139a2858bc16e16644704ff61cdd549be809f618d1f` |
| SSDEEP | `98304:hZOZbhh9aA/nd2/pMhMwa5W+91XMbEy6WnT+784swzlAruUXkg3nS7:DOZbhKAvbB4+ruUg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_7f71ee3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430"
    family = "unknown"
    file_name = "7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:17"
  condition:
    hash.sha256(0, filesize) == "7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430"
}
```

### Sample 80: `f5e560813e7c0a2a`

| Field | Value |
|---|---|
| SHA-256 | `f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5` |
| Family label | `unknown` |
| File name | `f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5` |
| File type | `sh` |
| First seen | `2026-12-15 19:05:08` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1fa6d1cc62025e525eec09e7e3452145` |
| SHA-1 | `d7178d83c3196d025dcd6f52be65c2c5ba9773a5` |
| SHA-256 | `f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5` |
| SHA3-384 | `6f49565ad262e0ec966774d98e9117968331d255aff116870f15a79704d54cf89b43e6e14dc74f87268514d2bec9437c` |
| TLSH | `T1CD515497FC78897136694430ACDA379AA8C28D3B58B57DC0B097F9249539064F1FE321` |
| SSDEEP | `48:5dCgBLrz01qiMp5SbLLmZQmtHHT18vANhWKVhNaG4hVh7ZhRfTH:5dC+H01TMfYLSZQmt5TqKVhNaG4H` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_f5e56081
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5"
    family = "unknown"
    file_name = "f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5"
    file_type = "sh"
    first_seen = "2026-12-15 19:05:08"
  condition:
    hash.sha256(0, filesize) == "f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5"
}
```

### Sample 81: `86a1d70718b969c2`

| Field | Value |
|---|---|
| SHA-256 | `86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427` |
| Family label | `Mirai` |
| File name | `86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427` |
| File type | `elf` |
| First seen | `2026-12-15 19:05:04` |
| Reporter | `anonymous` |
| Tags | `elf, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b644827ed184296e058408bf04e953f` |
| SHA-1 | `a2be49773894c2043f02de06199685795f2b319a` |
| SHA-256 | `86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427` |
| SHA3-384 | `0fd49b43b470d28ccb3dc39d63cdb629bd2a954fb871b8c54fab509cb00832ada5757f2396ef813ebae805880696d79c` |
| TLSH | `T167E34B85BD419A22C6C615B7FF1E42CD372713B8D3DA32079D286F24778A86A0F3B546` |
| TELFHASH | `t11dd01215d244895c130084d1d1f7a678e36af6a6240330e484ec7d858e52e67e632e06` |
| SSDEEP | `3072:dVi4wdWjGNhiXVgpTpbH9R2rlR/2c/oqjX4YD1TjAxNEqsf7:dVC2MuC9Sj/2cA4PD1T8PEqsT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_86a1d707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427"
    family = "Mirai"
    file_name = "86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:04"
  condition:
    hash.sha256(0, filesize) == "86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427"
}
```

### Sample 82: `c13ba8b3ec5a5ce1`

| Field | Value |
|---|---|
| SHA-256 | `c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641` |
| Family label | `unknown` |
| File name | `c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641` |
| File type | `sh` |
| First seen | `2026-12-15 19:04:58` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c517d75ff3b760db5449afba1bdd33d1` |
| SHA-1 | `8a73cdd06f7f642f6d975b05ff1a0364db2dec1f` |
| SHA-256 | `c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641` |
| SHA3-384 | `20eb1e5edb36d610597e83195cb65722db9616eb262f444014d33dc2ddf564a4970b93f306bc78d4d5408a012b83c019` |
| TLSH | `T1B8E0E527BF582236DF15C1527D980FC2C96C6837062A187878CD25BDA35B911B464F8F` |
| SSDEEP | `12:O+sWAVHA1rP54KcMiyZWyv7aEYGUpL/P3:O+nYHA1j54KcfO1v7aEypj3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_c13ba8b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641"
    family = "unknown"
    file_name = "c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:58"
  condition:
    hash.sha256(0, filesize) == "c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641"
}
```

### Sample 83: `15943de893c700cd`

| Field | Value |
|---|---|
| SHA-256 | `15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6` |
| Family label | `CatStorm` |
| File name | `15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:52` |
| Reporter | `anonymous` |
| Tags | `CatStorm, CoinMiner, elf, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62483830a5b12ddb30aa82eeea29210e` |
| SHA-1 | `3cf4607c08ac271e9fb409f8f3abfad2b106b308` |
| SHA-256 | `15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6` |
| SHA3-384 | `11ab0c38cbed83494cf2ed83b2b71b812b352898a6732c7dbe569c39230ad621fc5c06bbea2bf59744cf6dd68afee31d` |
| TLSH | `T11F461997B8C24942C4E83A7BB8BD81C433635EB99BC752566D05FE383ABE1D90E34714` |
| TELFHASH | `t142e0d8b19f1d33cc27d18494875a0a698ecd39f817513b8ccf6e260a8a554cf718912a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:oTr2YeBsWuQRgCmemPpb81xkn9Q2ldrth+kWYYtK5Ec:oTCYbr9Koh+NtAEc` |

#### Technical Assessment

- The sample is tracked as `CatStorm` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CatStorm_083_15943de8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6"
    family = "CatStorm"
    file_name = "15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:52"
  condition:
    hash.sha256(0, filesize) == "15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6"
}
```

### Sample 84: `6bae33421670f867`

| Field | Value |
|---|---|
| SHA-256 | `6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4` |
| Family label | `Mirai` |
| File name | `6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:46` |
| Reporter | `anonymous` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d77f4d500f075a47ea77148442eedef9` |
| SHA-1 | `0a189c0452528d53a929d9f7f539954397c59dd5` |
| SHA-256 | `6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4` |
| SHA3-384 | `f47c09dd525c1fe0ef0a22ba8c645740a3c0c247352a5f15ffa07fa4f8ce9d40b0861c649ba56e1001867fd4b421e81f` |
| TLSH | `T1C9D42855F8809FA1CAC02576F61D829C73174BB9D3EF72069A344B353BE696B0F3A241` |
| TELFHASH | `t1b1e0c02105a100bcf3d24156d1d769338c252dc9930429e7cf98e2637e03ef06561a33` |
| SSDEEP | `12288:a3ofUktjbEW3vca6T4iR0YpiQR8g9SgpjcV/:a3ofUQjbEWA7QQRy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_6bae3342
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4"
    family = "Mirai"
    file_name = "6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:46"
  condition:
    hash.sha256(0, filesize) == "6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4"
}
```

### Sample 85: `0909daaf0498e962`

| Field | Value |
|---|---|
| SHA-256 | `0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76` |
| Family label | `unknown` |
| File name | `0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:43` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, elf, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7c48225da1b5831dd355da6d7035cf87` |
| SHA-1 | `90e45735c914ca7244f906701f09923d2c412a74` |
| SHA-256 | `0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76` |
| SHA3-384 | `2b8fd208664010ee290f4e592901078c4d349daae63711c90fcfc904b7283b16a7490ed1d81fe7e9d7b9cb4155a689fe` |
| TLSH | `T17F863947ECA515E9C0EEC1348AB29623BBB17C494B3523D71B50F6282F73BD0A9B9354` |
| TELFHASH | `t1e272aa3149bc75b2b666da50f37374f896732cb56af474b11023a881efc1e811ca6877` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:Q3AlQgZ/HR/zfnjTi/7LxBPyY968dkAEQY:QmpVjoPaQY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_0909daaf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76"
    family = "unknown"
    file_name = "0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:43"
  condition:
    hash.sha256(0, filesize) == "0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76"
}
```

### Sample 86: `7b284e72b6419cb5`

| Field | Value |
|---|---|
| SHA-256 | `7b284e72b6419cb558bbbe97d070e80f3a2e971b65ee8aee7bc67da0b127e9ba` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.ppc` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d1bbd7fdb0f247fa9f8919d6c52bf0d` |
| SHA-1 | `7eb7eef23b25d9a1d847c5234cf7da93c0ae1c79` |
| SHA-256 | `7b284e72b6419cb558bbbe97d070e80f3a2e971b65ee8aee7bc67da0b127e9ba` |
| SHA3-384 | `8fa5edb37d3c575c9bf4074aae4ef0a609a4d05e2a106e3f188b9297574945a9234fe8739c6b2a120097c27e8516b9ac` |
| TLSH | `T1E6833A0173544F0BE8AA0AF5243F17E483FEED9021F4F6856A0FDA5A4235E37255AF98` |
| SSDEEP | `1536:i73mN3kSoMgE111YcdFwQ8K9MUnbje5GXSQE:irmuyHe59` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_7b284e72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b284e72b6419cb558bbbe97d070e80f3a2e971b65ee8aee7bc67da0b127e9ba"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.ppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:42"
  condition:
    hash.sha256(0, filesize) == "7b284e72b6419cb558bbbe97d070e80f3a2e971b65ee8aee7bc67da0b127e9ba"
}
```

### Sample 87: `227b822abd7f29b6`

| Field | Value |
|---|---|
| SHA-256 | `227b822abd7f29b653ab459eeb84b0323e188b40a39c527e8af29ff9f3136d6c` |
| Family label | `Mirai` |
| File name | `nklarm7` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f896f3fb5050b017fa4ab3f3e122cfbb` |
| SHA-1 | `c64e4e0af3befeca2b26316e9731eb00752aa32b` |
| SHA-256 | `227b822abd7f29b653ab459eeb84b0323e188b40a39c527e8af29ff9f3136d6c` |
| SHA3-384 | `69e230e2187e316dd90af92471cb6ce258d4a997515ccc6b03c94db7c45559223355b11086339175955dc3f5698bffce` |
| TLSH | `T1CA043A4ABD819F21D5C526BBFE5E528D33131BB8E3EA71129D246B2463CB91B0F3B501` |
| TELFHASH | `t160c0121ac90684ad9311155046fa7b75f7c0956767045dd2a5cdcd11de734817011e03` |
| SSDEEP | `3072:LCT4VcHcXPPsG17tjFiNUvoaSegdEfDAatlwI+KgzmcWV+D1O8M72AuMdT:LCMqHcXPPsGMOg3kDAatlwI+Fmn+ZO8e` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_227b822a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "227b822abd7f29b653ab459eeb84b0323e188b40a39c527e8af29ff9f3136d6c"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:39"
  condition:
    hash.sha256(0, filesize) == "227b822abd7f29b653ab459eeb84b0323e188b40a39c527e8af29ff9f3136d6c"
}
```

### Sample 88: `5cecd543007d3e3d`

| Field | Value |
|---|---|
| SHA-256 | `5cecd543007d3e3de38ef2d9f27c5f16489ab914f5a90d4242bc4b15a8f715c9` |
| Family label | `Mirai` |
| File name | `MMaaRRiiOisecTanee.sh4` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d538453b31b90d2b7ca44e4637787697` |
| SHA-1 | `858c3556cd5ae284a0415f5599f9dc1b32cbb067` |
| SHA-256 | `5cecd543007d3e3de38ef2d9f27c5f16489ab914f5a90d4242bc4b15a8f715c9` |
| SHA3-384 | `c9db7983d6d72ec0c48b06aaca1656e743bf3725b40725b68d3898d06589a3aca586777bf9b17ec3ccbe426ccd779104` |
| TLSH | `T134739E7AC1B8AE94C1048A74A5AC99B48B53A40466B33FF1CAC1CF650447EFCF6197F6` |
| SSDEEP | `1536:N/p4+ZMBtVwtbaawf477pBESmyFZUMAQSZZJXP3IrDCe2b:NB40MHVKECASlbojZJfIrD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_5cecd543
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cecd543007d3e3de38ef2d9f27c5f16489ab914f5a90d4242bc4b15a8f715c9"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.sh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:37"
  condition:
    hash.sha256(0, filesize) == "5cecd543007d3e3de38ef2d9f27c5f16489ab914f5a90d4242bc4b15a8f715c9"
}
```

### Sample 89: `6e518e193e471e6c`

| Field | Value |
|---|---|
| SHA-256 | `6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3` |
| Family label | `unknown` |
| File name | `6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3` |
| File type | `sh` |
| First seen | `2026-12-15 19:04:36` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b00c55742c2fa625dc5928a2b75c4e0` |
| SHA-1 | `3c7c8eb07bf794cfb8fa7de5c9f4ddc2ca73d197` |
| SHA-256 | `6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3` |
| SHA3-384 | `54016d51253764c0cb82e6abba4b826404876ce47c261383107b02214c0b8cdfe83898f947587d3a9826addbd8103995` |
| TLSH | `T1E022A662FD345D7136E9C03CAACA2695D78E4E2706293C54B41EA8183F3D354B17CBAA` |
| SSDEEP | `192:3Vq7EffQZE2UXepwZ2gEXGLXiTTLWyMWVKnD8X8hg4mcWLCW5zCviWf414EvxB:lBOE5eWZiTTLWz6KD8shg4lWLNzC6Wf6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_6e518e19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3"
    family = "unknown"
    file_name = "6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:36"
  condition:
    hash.sha256(0, filesize) == "6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3"
}
```

### Sample 90: `8eef645aacc8ba29`

| Field | Value |
|---|---|
| SHA-256 | `8eef645aacc8ba29524ab7cc9e3ca1d94a841861bab29b6d1b62f9f702b3f6b7` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `732462041858ea6c6a44a8d1dd981b83` |
| SHA-1 | `30e6428b98e0be5c7bdb6e2727491b53a1a0dfca` |
| SHA-256 | `8eef645aacc8ba29524ab7cc9e3ca1d94a841861bab29b6d1b62f9f702b3f6b7` |
| SHA3-384 | `f8c1455ab61083fd3d387746e8034cfb55ab4dea7923d3a775761b1e95512ba94485d088f0e180b9a599207287c78ef9` |
| TLSH | `T11614D71E7E218F7DF768C6344BB78B31979923E626E1D681D2ACE5011E1034D681FFA8` |
| TELFHASH | `t17b318d5c497823e097711c9d5adefb37e16130df1a252d378e00a9a9ab6cd825d00c1c` |
| SSDEEP | `6144:zpQWVRKo5MF5maR5RCOJX7bp1/2MlJfM72Ef5v:NQoYR5B7iv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_8eef645a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8eef645aacc8ba29524ab7cc9e3ca1d94a841861bab29b6d1b62f9f702b3f6b7"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:34"
  condition:
    hash.sha256(0, filesize) == "8eef645aacc8ba29524ab7cc9e3ca1d94a841861bab29b6d1b62f9f702b3f6b7"
}
```

### Sample 91: `c9959f720736dd07`

| Field | Value |
|---|---|
| SHA-256 | `c9959f720736dd07935b3a2915593e80dacb87c9277eba47e2a5c7e9ac92382c` |
| Family label | `Mirai` |
| File name | `nabmpsl` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e9cca546b4ba5aa643fdf9a4eac0e51d` |
| SHA-1 | `b15ddc8154e3cde97dab127c26c6ad926978e1b0` |
| SHA-256 | `c9959f720736dd07935b3a2915593e80dacb87c9277eba47e2a5c7e9ac92382c` |
| SHA3-384 | `9ce3669f906459ef5ea4d30714d54bdff5d65b91ae3c63df69f3d315815eb597d0080e76d91e49327662bf81f7f5d8f5` |
| TLSH | `T11F14170ABB214FFBD86FCC3746B90B4A258C551222A83B753674D918F64B24F5EE3874` |
| SSDEEP | `3072:ZGt6DL3B6ji2IGuAPtdwU/v4zqidWoUVAV1M72gDM5jhL:QQL3AjzTuArmdW9u1M72gDwjhL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_c9959f72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9959f720736dd07935b3a2915593e80dacb87c9277eba47e2a5c7e9ac92382c"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:32"
  condition:
    hash.sha256(0, filesize) == "c9959f720736dd07935b3a2915593e80dacb87c9277eba47e2a5c7e9ac92382c"
}
```

### Sample 92: `cb6ae0d99c918e27`

| Field | Value |
|---|---|
| SHA-256 | `cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb` |
| Family label | `unknown` |
| File name | `cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb` |
| File type | `sh` |
| First seen | `2026-12-15 19:04:32` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `161054f78012ef61c35fecd34838e247` |
| SHA-1 | `94d7813b6694ca47b03e65132583771eff4adbcf` |
| SHA-256 | `cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb` |
| SHA3-384 | `a27e0971a70ddacc2c347de1dc954ccd89a590163ae104520e90a3abcd0dc561a6bc60224bd0b0b5e09e7c299d272935` |
| TLSH | `T1B94145F8D87C8831F199085CBA8D7A893DA6AA3F06F135A5B153AC51307C51B707DB23` |
| SSDEEP | `48:sSGq6O7NRD/Gk8XtzfWHKLyeLl3u9c7LQs:AfSRDy9fWHKGeJ3uILQs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_cb6ae0d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb"
    family = "unknown"
    file_name = "cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:32"
  condition:
    hash.sha256(0, filesize) == "cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb"
}
```

### Sample 93: `c07da242b5caa9df`

| Field | Value |
|---|---|
| SHA-256 | `c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b` |
| Family label | `unknown` |
| File name | `c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b` |
| File type | `sh` |
| First seen | `2026-12-15 19:04:28` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `73cceed22636f89880051c6d740f786b` |
| SHA-1 | `ab33c905123fb80520773babea96f34ce3dc5e8a` |
| SHA-256 | `c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b` |
| SHA3-384 | `0ebddefa2eff8914288d2eff468d487b3f5e82d1c35742013215c210a2dcad0a26630c02f53b02980f4f931387d895a4` |
| TLSH | `T1ADE173F5F9B88A60714C8078799EA060BD838E2F06B57D54F15BEC692B6C21570BD272` |
| SSDEEP | `192:cCtR02ZvX6HtJjrG1vBGPigswX0plpWYWdyYL+A+HBI:FtRFZf6T2J2sNpxAoA+O` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_c07da242
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b"
    family = "unknown"
    file_name = "c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:28"
  condition:
    hash.sha256(0, filesize) == "c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b"
}
```

### Sample 94: `261a1d52516bf324`

| Field | Value |
|---|---|
| SHA-256 | `261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf` |
| Family label | `Gafgyt` |
| File name | `261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:24` |
| Reporter | `anonymous` |
| Tags | `elf, Gafgyt, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `629b3bfbb4bb4e34f5a6da0e0f5ddc2e` |
| SHA-1 | `8cf8052da99c6c1d2ef6ff61a79d785d77420c98` |
| SHA-256 | `261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf` |
| SHA3-384 | `98f3d398cb90b97b04e7f03d32e4b8495446d3c511e0ee81e07a99ac1d0e1f8fce759554ce29d1563f12d5edec85ad35` |
| TLSH | `T12C741907FAB1A59CD9B5803862BE43B5C798E0DE1366B74DDB9E99A0BD184007F1C3D2` |
| SSDEEP | `6144:HCsi50QwCb+TfKXcq9TdPvKMaCCLptOttP7/kRw:C0k+GtdnE10tPD` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_094_261a1d52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf"
    family = "Gafgyt"
    file_name = "261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:24"
  condition:
    hash.sha256(0, filesize) == "261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf"
}
```

### Sample 95: `3fa935033b79bbb3`

| Field | Value |
|---|---|
| SHA-256 | `3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345` |
| Family label | `Mirai` |
| File name | `3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:18` |
| Reporter | `anonymous` |
| Tags | `elf, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f57df33c98fd6115092edc3dd8260373` |
| SHA-1 | `79237f68124b60ac8b72f3f9caaf3e01c3bc6243` |
| SHA-256 | `3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345` |
| SHA3-384 | `76a3d52be05afe7e130022bae44e7f9cf0c12aacf0fc6e5a530f820e719419a00ad3650e45488704d6de8aa4b99443eb` |
| TLSH | `T16C043C82E6418A13C1D31777FAAF414A33229B94D3D7730699286FF43F87A5E0E63A45` |
| TELFHASH | `t16431c0b1572b56155a65cfec99ec73ba022c86121346df33fe2580fc540a09db525c4f` |
| SSDEEP | `3072:SUosSKz3sHKEEPh8MOkO4a+hwZPBa9cDBPJZLVizwX3ybD2J1rjzM+M/9Wz04VAl:SoSKz3sH3EPh8MOS3hw1Ba9cDBPJZpij` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_3fa93503
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345"
    family = "Mirai"
    file_name = "3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:18"
  condition:
    hash.sha256(0, filesize) == "3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345"
}
```

### Sample 96: `88d7ceee69cb6fed`

| Field | Value |
|---|---|
| SHA-256 | `88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191` |
| Family label | `Mirai` |
| File name | `88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:14` |
| Reporter | `anonymous` |
| Tags | `elf, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `381efed086227a632768bfe3acd9808a` |
| SHA-1 | `fea50553739856e63e08e1df7f9b3d01b49256ab` |
| SHA-256 | `88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191` |
| SHA3-384 | `2ef3c29da5d44ddacd2af2cdd20bf1b997a5429a4f5710d9f79ea3cea05331f1cbc0b9caaed5252f07d54719c43a7dca` |
| TLSH | `T1FE5359C4A283D8F4FC5601701177F3734B73FA394029DA97D369A932ACA2A01E65739C` |
| TELFHASH | `t1be3158b71d6a4ce8b3e46844c71b2b820a77d17b196073f041b39cd123fad909069c39` |
| SSDEEP | `1536:mZq3auLxIP19kuPJj88EfOdRKAIMt4X8pGQdGqLG+VdfdM:YuFSTkuhj8TOTKAIs4adzC+i` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_88d7ceee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191"
    family = "Mirai"
    file_name = "88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:14"
  condition:
    hash.sha256(0, filesize) == "88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191"
}
```

### Sample 97: `a6766a5b28d79a89`

| Field | Value |
|---|---|
| SHA-256 | `a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be` |
| Family label | `unknown` |
| File name | `a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be` |
| File type | `sh` |
| First seen | `2026-12-15 19:04:08` |
| Reporter | `anonymous` |
| Tags | `CoinMiner, sh, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `691196797b7f2256869b129a303d5619` |
| SHA-1 | `b59d158c1bd975e9184336d38a69f6071a27ddf6` |
| SHA-256 | `a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be` |
| SHA3-384 | `2aac7d4b4c75f2a1e2e871bb71438cd88681fc82d4f9d9424860ebf50c4281fb014ece29a6dfdc087984be5159499883` |
| TLSH | `T1CB31BDB0F8704E31756CC818FB5B95A549861A6B69BD3E91E197FD30201CE8FA160722` |
| SSDEEP | `24:jRt1u8JywFGa/ouO6waHD4BaMuLca0GzbR0xLJLdNS8Zx95bRsuR:9Huky0Ga/ouO6ZcBaMuLf0qKLJLDPZHR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_a6766a5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be"
    family = "unknown"
    file_name = "a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:08"
  condition:
    hash.sha256(0, filesize) == "a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be"
}
```

### Sample 98: `86efa61ab2b32501`

| Field | Value |
|---|---|
| SHA-256 | `86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f` |
| Family label | `Mirai` |
| File name | `86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:04` |
| Reporter | `anonymous` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68a248c7ef0cae0a0eda3a02b5648c92` |
| SHA-1 | `1dd2b1fa6fb6a61cebd2905e2a99daeb348a70d0` |
| SHA-256 | `86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f` |
| SHA3-384 | `6dda989384a37f6e145213e52b91c6bf0365e6c708309240cde8638b56d5dacf33ac56fc54f5afdc3e1e26690338f7dd` |
| TLSH | `T1B2340965FD439691C4C4DAB9A75DC3C8334303AFDBEB3211ED458A2465BED5ACF2AA00` |
| TELFHASH | `t13b81e26c0cba60b5f2d6e4e562abe460593c1c4dafa935f20a91b85ddd83ec148e2c17` |
| SSDEEP | `6144:FsuVQCxlREjRa1M+79mYq5bFV7yDDai7C6:FsuVQCyjY1r9jq5bFVyDL7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_86efa61a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f"
    family = "Mirai"
    file_name = "86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:04"
  condition:
    hash.sha256(0, filesize) == "86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f"
}
```

### Sample 99: `f1c33d58d7c93abc`

| Field | Value |
|---|---|
| SHA-256 | `f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1` |
| Family label | `Mirai` |
| File name | `f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:02` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b74eed6e0e8ba63146d2987cc151592` |
| SHA-1 | `3c470b048543b8dca023d2bf2e26f6940a9b244e` |
| SHA-256 | `f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1` |
| SHA3-384 | `b06a383d3c2534dceadd13f048382a9048860270062b2de1723d4c62d93b4fb8734eb93410dddfe472e3368c8f347ce5` |
| TLSH | `T1E7056C63EA14CF5FC407937158B2CB2086866D771AF22B472268D76C7E311BD6D1BAE0` |
| SSDEEP | `12288:ntVmt17fovsS0LLLLbaoKIPOIRn5P95w6ZrscpWeajoQ5:ES0LLLLbaar5PHrPsB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_f1c33d58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1"
    family = "Mirai"
    file_name = "f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:02"
  condition:
    hash.sha256(0, filesize) == "f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1"
}
```

### Sample 100: `b7de36c48f4c8b08`

| Field | Value |
|---|---|
| SHA-256 | `b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b` |
| Family label | `unknown` |
| File name | `b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b` |
| File type | `elf` |
| First seen | `2026-12-15 19:04:00` |
| Reporter | `anonymous` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e20e61280f0a593f8c0b984da72c732f` |
| SHA-1 | `2934fd3324a3e2195200402a528ebeab94c68dca` |
| SHA-256 | `b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b` |
| SHA3-384 | `ba28f786b81356900b4db94a20aa9123be26e31598e93c9fcbdac85484ddc7a164b0f128efc930f47808eb08cfeb165f` |
| TLSH | `T1A9059D02FAD040FDC4DDC575CB8BE6177A72B4C26934A22F669C1A203F59E72A72E741` |
| TELFHASH | `t182518702643b8a34f676a5b0ac29abd24217d7212571eb245f78d5c8bc3e406f515fcf` |
| SSDEEP | `12288:3fzHRLOIf3lPVVKWg8lGgPH8Nj1hHeRh0lAwiUE/37s7nyUfKkJRYJc:DRL1t8W9Ugf8Nj1YRhsAl9v4yUKkJt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_b7de36c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b"
    family = "unknown"
    file_name = "b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:00"
  condition:
    hash.sha256(0, filesize) == "b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b"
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
 * Generated: 2026-12-15T19:38:42.670195+00:00
 */

rule MalwareBazaar_unknown_001_13d4b458
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13d4b458906fc5fa70450c483dc398af9317ff008595ab779a1b94244f9c1c1c"
    family = "unknown"
    file_name = "agent.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:37:39"
  condition:
    hash.sha256(0, filesize) == "13d4b458906fc5fa70450c483dc398af9317ff008595ab779a1b94244f9c1c1c"
}

rule MalwareBazaar_unknown_002_24990fc9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24990fc919c6cc772b10f1ef2f28f338494faa0d76dc457fe91665c90425e26f"
    family = "unknown"
    file_name = "go.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:37:36"
  condition:
    hash.sha256(0, filesize) == "24990fc919c6cc772b10f1ef2f28f338494faa0d76dc457fe91665c90425e26f"
}

rule MalwareBazaar_unknown_003_3fea8edd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fea8eddf97745270ce23f891b2c8b1aff217cd456533bb528a2c9e83e52304c"
    family = "unknown"
    file_name = "agent.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:37:34"
  condition:
    hash.sha256(0, filesize) == "3fea8eddf97745270ce23f891b2c8b1aff217cd456533bb528a2c9e83e52304c"
}

rule MalwareBazaar_unknown_004_a50228a5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a50228a5d0f6b36efb11ae32aea8762d7060cad111d2c3f24a49dafd0d4cd0ff"
    family = "unknown"
    file_name = "MMaaRRiiOisecTanee.i486"
    file_type = "elf"
    first_seen = "2026-12-15 19:37:30"
  condition:
    hash.sha256(0, filesize) == "a50228a5d0f6b36efb11ae32aea8762d7060cad111d2c3f24a49dafd0d4cd0ff"
}

rule MalwareBazaar_unknown_005_98a5ff52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98a5ff526bcdc19f755a583b6436331921853e93869d435699132e1de24164c5"
    family = "unknown"
    file_name = "bot_mipsel"
    file_type = "elf"
    first_seen = "2026-12-15 19:34:29"
  condition:
    hash.sha256(0, filesize) == "98a5ff526bcdc19f755a583b6436331921853e93869d435699132e1de24164c5"
}

rule MalwareBazaar_unknown_006_05c90362
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05c903621106b1f3195fcbce11a78448fb3f1677e05b01078783f7e460a6cf60"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-15 19:32:22"
  condition:
    hash.sha256(0, filesize) == "05c903621106b1f3195fcbce11a78448fb3f1677e05b01078783f7e460a6cf60"
}

rule MalwareBazaar_unknown_007_6e030d55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e030d55fa4c0abe877c04b8dc2cb4a352ce046aa8f74ab9696d88e19e65e7f4"
    family = "unknown"
    file_name = "Invoice_523.vhdx"
    file_type = "vhdx"
    first_seen = "2026-12-15 19:32:18"
  condition:
    hash.sha256(0, filesize) == "6e030d55fa4c0abe877c04b8dc2cb4a352ce046aa8f74ab9696d88e19e65e7f4"
}

rule MalwareBazaar_unknown_008_0174c961
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0174c961637ee4f458cba565b2ed26dae8024afad8bc6ffa682126b928619cd4"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-15 19:31:36"
  condition:
    hash.sha256(0, filesize) == "0174c961637ee4f458cba565b2ed26dae8024afad8bc6ffa682126b928619cd4"
}

rule MalwareBazaar_Prometei_009_e6d80ef3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6d80ef385502138e1bbedb2a944a64481dada0a06153083034c5d175be651e9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:31:34"
  condition:
    hash.sha256(0, filesize) == "e6d80ef385502138e1bbedb2a944a64481dada0a06153083034c5d175be651e9"
}

rule MalwareBazaar_Mirai_010_1ac36a7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ac36a7b77bba1447995fd25d570a34d904fb3b86d8e763268b3ce6312da29b1"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:31:31"
  condition:
    hash.sha256(0, filesize) == "1ac36a7b77bba1447995fd25d570a34d904fb3b86d8e763268b3ce6312da29b1"
}

rule MalwareBazaar_Mirai_011_2aea7c48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2aea7c4804eb84fd17f7a7628bcbb3fabb479f23d409b9e9f4ad0dbf667a5fde"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:30:38"
  condition:
    hash.sha256(0, filesize) == "2aea7c4804eb84fd17f7a7628bcbb3fabb479f23d409b9e9f4ad0dbf667a5fde"
}

rule MalwareBazaar_DDoSAgent_012_68033a40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68033a40209cb81e24aa3b4e2d710bfb37cf5702504fd3a4c3842b3b0f49459c"
    family = "DDoSAgent"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-15 19:30:36"
  condition:
    hash.sha256(0, filesize) == "68033a40209cb81e24aa3b4e2d710bfb37cf5702504fd3a4c3842b3b0f49459c"
}

rule MalwareBazaar_Mirai_013_64207374
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6420737499f4ed2f6a38258ee30ba9a387bf25e9a48b613e1bed7becf83f7b7b"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:30:33"
  condition:
    hash.sha256(0, filesize) == "6420737499f4ed2f6a38258ee30ba9a387bf25e9a48b613e1bed7becf83f7b7b"
}

rule MalwareBazaar_unknown_014_1dc44cec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1dc44cec4c27efa1d57672f30415cf890176c085252737801759625e90b0169c"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-15 19:29:30"
  condition:
    hash.sha256(0, filesize) == "1dc44cec4c27efa1d57672f30415cf890176c085252737801759625e90b0169c"
}

rule MalwareBazaar_Mirai_015_93c24d9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93c24d9e7439a20494a4601694daf292f636131cfafe1e17d99df68056bea467"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-15 19:28:28"
  condition:
    hash.sha256(0, filesize) == "93c24d9e7439a20494a4601694daf292f636131cfafe1e17d99df68056bea467"
}

rule MalwareBazaar_Prometei_016_9f4a5f24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f4a5f24016b88c10996b579bb525432eb24de899e05672aaf63c4f60a98545a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:27:31"
  condition:
    hash.sha256(0, filesize) == "9f4a5f24016b88c10996b579bb525432eb24de899e05672aaf63c4f60a98545a"
}

rule MalwareBazaar_Mirai_017_4b340ea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b340ea1838ac087fe93a0e2dd885c40ade74a98e76f18b32e987397f65d7906"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.aarch64"
    file_type = "elf"
    first_seen = "2026-12-15 19:26:33"
  condition:
    hash.sha256(0, filesize) == "4b340ea1838ac087fe93a0e2dd885c40ade74a98e76f18b32e987397f65d7906"
}

rule MalwareBazaar_Mirai_018_de07e21e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de07e21e3449cacb24e77fe11a1b9abcb373659e2031dfcbd1c10b81a1ffab06"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-15 19:26:30"
  condition:
    hash.sha256(0, filesize) == "de07e21e3449cacb24e77fe11a1b9abcb373659e2031dfcbd1c10b81a1ffab06"
}

rule MalwareBazaar_unknown_019_5e520499
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e520499fb4eded2e77d112a01c5389cc9241ee5b9b0713cbd30f3d38fc24c0d"
    family = "unknown"
    file_name = "fontdrvhost.exe"
    file_type = "exe"
    first_seen = "2026-12-15 19:26:22"
  condition:
    hash.sha256(0, filesize) == "5e520499fb4eded2e77d112a01c5389cc9241ee5b9b0713cbd30f3d38fc24c0d"
}

rule MalwareBazaar_Mirai_020_5b1a5e86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b1a5e86066efcabf89540564317f4d51460bb097602b9ccf611f7187de84836"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:25:31"
  condition:
    hash.sha256(0, filesize) == "5b1a5e86066efcabf89540564317f4d51460bb097602b9ccf611f7187de84836"
}

rule MalwareBazaar_unknown_021_3942c247
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec"
    family = "unknown"
    file_name = "fontdrvhost.exe"
    file_type = "exe"
    first_seen = "2026-12-15 19:25:23"
  condition:
    hash.sha256(0, filesize) == "3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec"
}

rule MalwareBazaar_unknown_022_31123012
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875"
    family = "unknown"
    file_name = "ZoomInstallerFull.exe"
    file_type = "exe"
    first_seen = "2026-12-15 19:24:56"
  condition:
    hash.sha256(0, filesize) == "3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875"
}

rule MalwareBazaar_unknown_023_1368eafc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1368eafca0a9d9d5a03102b2252b2b9854cbcef4a4dbaf42487f19cfcff25af6"
    family = "unknown"
    file_name = "wdx_x64.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:23:32"
  condition:
    hash.sha256(0, filesize) == "1368eafca0a9d9d5a03102b2252b2b9854cbcef4a4dbaf42487f19cfcff25af6"
}

rule MalwareBazaar_unknown_024_dbb70204
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dbb70204beef378afac4a6f429647287dffc9f15bad0c9581db645570d911fee"
    family = "unknown"
    file_name = "x64"
    file_type = "elf"
    first_seen = "2026-12-15 19:23:28"
  condition:
    hash.sha256(0, filesize) == "dbb70204beef378afac4a6f429647287dffc9f15bad0c9581db645570d911fee"
}

rule MalwareBazaar_Mirai_025_254837c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599"
    family = "Mirai"
    file_name = "254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599"
    file_type = "elf"
    first_seen = "2026-12-15 19:23:21"
  condition:
    hash.sha256(0, filesize) == "254837c6cf366393c6d4245a302b6f4ce797a5b7369ad24bb7a2ab15fbdef599"
}

rule MalwareBazaar_Mirai_026_feda369d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "feda369d68a1d183f3f40d0651dcbc5818328c95d04735f3d54913823b567351"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:22:34"
  condition:
    hash.sha256(0, filesize) == "feda369d68a1d183f3f40d0651dcbc5818328c95d04735f3d54913823b567351"
}

rule MalwareBazaar_Mirai_027_5efdfd16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5efdfd1698724d50b7c47be4fdf5886e6e1e23817705306c7d7aabdacf4995a1"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.spc"
    file_type = "elf"
    first_seen = "2026-12-15 19:22:32"
  condition:
    hash.sha256(0, filesize) == "5efdfd1698724d50b7c47be4fdf5886e6e1e23817705306c7d7aabdacf4995a1"
}

rule MalwareBazaar_Prometei_028_d5378973
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5378973fd9b9faed15ae51b41bf57517f347522f098a99bfc450a75e1b24a59"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:36"
  condition:
    hash.sha256(0, filesize) == "d5378973fd9b9faed15ae51b41bf57517f347522f098a99bfc450a75e1b24a59"
}

rule MalwareBazaar_Mirai_029_d8c39235
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8c39235c5bc13192a64bd46b9fe4db7437fb8a186e51e9b21b690331d56cecb"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.arm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:33"
  condition:
    hash.sha256(0, filesize) == "d8c39235c5bc13192a64bd46b9fe4db7437fb8a186e51e9b21b690331d56cecb"
}

rule MalwareBazaar_Mirai_030_3a5c4058
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a5c40582bef1878656b56589694a54ce36d18459fc356dbfa98719356433324"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:31"
  condition:
    hash.sha256(0, filesize) == "3a5c40582bef1878656b56589694a54ce36d18459fc356dbfa98719356433324"
}

rule MalwareBazaar_Prometei_031_6980899c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6980899c3907d74fd2e2124d4ba0c7078ac052e1affa7f84bd0aa35e00c59d05"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-15 19:21:28"
  condition:
    hash.sha256(0, filesize) == "6980899c3907d74fd2e2124d4ba0c7078ac052e1affa7f84bd0aa35e00c59d05"
}

rule MalwareBazaar_Mirai_032_32ce34b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32ce34b7d036c67ec80fdfd3d0be15a3303064fa8e1b2e99b8dea5269b03a50c"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:20:37"
  condition:
    hash.sha256(0, filesize) == "32ce34b7d036c67ec80fdfd3d0be15a3303064fa8e1b2e99b8dea5269b03a50c"
}

rule MalwareBazaar_unknown_033_70420684
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70420684fb41bc5e5100e2d260b0d53aa13f92b49a07a4fdbe9c746ed6ff0042"
    family = "unknown"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-15 19:20:35"
  condition:
    hash.sha256(0, filesize) == "70420684fb41bc5e5100e2d260b0d53aa13f92b49a07a4fdbe9c746ed6ff0042"
}

rule MalwareBazaar_Mirai_034_17fb66a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17fb66a34fd0e9643ae9b93b8535e5de71e3c2c998caaa2f7d78ab2f1da483dd"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:20:32"
  condition:
    hash.sha256(0, filesize) == "17fb66a34fd0e9643ae9b93b8535e5de71e3c2c998caaa2f7d78ab2f1da483dd"
}

rule MalwareBazaar_Mirai_035_2986fea2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2986fea23f8874b4c3d8a4c46ae91f644a29608eb2210eb519dffca75515b2f3"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.arm"
    file_type = "elf"
    first_seen = "2026-12-15 19:19:34"
  condition:
    hash.sha256(0, filesize) == "2986fea23f8874b4c3d8a4c46ae91f644a29608eb2210eb519dffca75515b2f3"
}

rule MalwareBazaar_Mirai_036_2b4c3c79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b4c3c7977de27d2dbd444eb77a31902506347854d7393e4d3ce758ac2fa0127"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:19:32"
  condition:
    hash.sha256(0, filesize) == "2b4c3c7977de27d2dbd444eb77a31902506347854d7393e4d3ce758ac2fa0127"
}

rule MalwareBazaar_Mirai_037_e39c25a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e39c25a34c9e91cf5263b61cc8c524b30050b7d8d9fcdb40b8ce6b687374cc6a"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-15 19:19:29"
  condition:
    hash.sha256(0, filesize) == "e39c25a34c9e91cf5263b61cc8c524b30050b7d8d9fcdb40b8ce6b687374cc6a"
}

rule MalwareBazaar_Mirai_038_6e02f5d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e02f5d597623a0c27f3cc934e8013ac666b105d2716b97429703f1e77d10512"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:18:34"
  condition:
    hash.sha256(0, filesize) == "6e02f5d597623a0c27f3cc934e8013ac666b105d2716b97429703f1e77d10512"
}

rule MalwareBazaar_Mirai_039_14c06e63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14c06e632c3e3e0f6c5b9bf5f83b571530deb908037ba797f54b6b9d83be2071"
    family = "Mirai"
    file_name = "jklarm7"
    file_type = "elf"
    first_seen = "2026-12-15 19:18:32"
  condition:
    hash.sha256(0, filesize) == "14c06e632c3e3e0f6c5b9bf5f83b571530deb908037ba797f54b6b9d83be2071"
}

rule MalwareBazaar_unknown_040_f3c06ac7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3c06ac7710fde427d62f0b811955ee6103f7110e7c42a3feca59fd95a8e3f25"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-15 19:18:23"
  condition:
    hash.sha256(0, filesize) == "f3c06ac7710fde427d62f0b811955ee6103f7110e7c42a3feca59fd95a8e3f25"
}

rule MalwareBazaar_unknown_041_56b9bbaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56b9bbaad1cf9acd27b821e1cae7cea88810a50b9147179ab216a9626e54a201"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:38"
  condition:
    hash.sha256(0, filesize) == "56b9bbaad1cf9acd27b821e1cae7cea88810a50b9147179ab216a9626e54a201"
}

rule MalwareBazaar_unknown_042_d6c4f11d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c4f11dd924cad1223f0442f655c59ee8fb2b14f496ebc1272a6f65131bd61d"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:35"
  condition:
    hash.sha256(0, filesize) == "d6c4f11dd924cad1223f0442f655c59ee8fb2b14f496ebc1272a6f65131bd61d"
}

rule MalwareBazaar_Mirai_043_4eec8cba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4eec8cba0b4ec3bac9f222ad9f23e73d29a5983cfc17b674786fb89be8f541f2"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:32"
  condition:
    hash.sha256(0, filesize) == "4eec8cba0b4ec3bac9f222ad9f23e73d29a5983cfc17b674786fb89be8f541f2"
}

rule MalwareBazaar_Mirai_044_eccec7f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eccec7f9be121161bed0b90439453260c5703295340d6dfda2f6982f1a6fb6c2"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.mpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:30"
  condition:
    hash.sha256(0, filesize) == "eccec7f9be121161bed0b90439453260c5703295340d6dfda2f6982f1a6fb6c2"
}

rule MalwareBazaar_unknown_045_90c14e59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5"
    family = "unknown"
    file_name = "90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5"
    file_type = "elf"
    first_seen = "2026-12-15 19:17:16"
  condition:
    hash.sha256(0, filesize) == "90c14e59de819cd460ac38438815f8b23da869bdcbdf3b3d8ae925dc6e9e12f5"
}

rule MalwareBazaar_Mirai_046_80fa0349
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80fa0349c797420820813923b493e676f59049845ffa01ad89baa604fb222695"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.x86"
    file_type = "elf"
    first_seen = "2026-12-15 19:16:31"
  condition:
    hash.sha256(0, filesize) == "80fa0349c797420820813923b493e676f59049845ffa01ad89baa604fb222695"
}

rule MalwareBazaar_VisionBot_047_8ac50b76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ac50b76ca3e4e47eb81b09b3bad8e938cc308f1e6d73e7de800459e47bd35d2"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-15 19:16:25"
  condition:
    hash.sha256(0, filesize) == "8ac50b76ca3e4e47eb81b09b3bad8e938cc308f1e6d73e7de800459e47bd35d2"
}

rule MalwareBazaar_unknown_048_b5c0d3a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5c0d3a4735e11a61fa494d8c67ac2dcf75ad668f14d349f30c9e29fddb16c6d"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:41"
  condition:
    hash.sha256(0, filesize) == "b5c0d3a4735e11a61fa494d8c67ac2dcf75ad668f14d349f30c9e29fddb16c6d"
}

rule MalwareBazaar_unknown_049_b75c29fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b75c29fba3313c1d230ee719d922a8ffe8678ff335891322aa5bc772fe5491a7"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:38"
  condition:
    hash.sha256(0, filesize) == "b75c29fba3313c1d230ee719d922a8ffe8678ff335891322aa5bc772fe5491a7"
}

rule MalwareBazaar_Mirai_050_ad53a8de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad53a8de6fc2840f270b8950f808405b7417366d4f619b95fd9736a9d1c68f40"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:35"
  condition:
    hash.sha256(0, filesize) == "ad53a8de6fc2840f270b8950f808405b7417366d4f619b95fd9736a9d1c68f40"
}

rule MalwareBazaar_Mirai_051_500c84c2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "500c84c2c4d0aa630aa8a29006c6fe671fa75ff02eeba11ceb7a988d89b45e75"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:15:33"
  condition:
    hash.sha256(0, filesize) == "500c84c2c4d0aa630aa8a29006c6fe671fa75ff02eeba11ceb7a988d89b45e75"
}

rule MalwareBazaar_Mirai_052_24a55684
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24a55684e605cd97826d70600367e0116c6e492b9b8e5d8fc1f60b5abbeb45f6"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-15 19:14:33"
  condition:
    hash.sha256(0, filesize) == "24a55684e605cd97826d70600367e0116c6e492b9b8e5d8fc1f60b5abbeb45f6"
}

rule MalwareBazaar_Mirai_053_c9f9fb04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9f9fb049044afd9fc7ab77bdb2a66511badf7daefc05778e68ac8b1f107aa4c"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-15 19:14:30"
  condition:
    hash.sha256(0, filesize) == "c9f9fb049044afd9fc7ab77bdb2a66511badf7daefc05778e68ac8b1f107aa4c"
}

rule MalwareBazaar_Mirai_054_4467475b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4467475b48b0a791d6418463bd3171871f59b8ea8a1cfed6dbaa947b31716526"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-15 19:13:33"
  condition:
    hash.sha256(0, filesize) == "4467475b48b0a791d6418463bd3171871f59b8ea8a1cfed6dbaa947b31716526"
}

rule MalwareBazaar_Mirai_055_9c3d6ab7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c3d6ab7504cd5cd18dcdf5491fc17fde669fdea607826e7f9d4a37356539e29"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-15 19:13:31"
  condition:
    hash.sha256(0, filesize) == "9c3d6ab7504cd5cd18dcdf5491fc17fde669fdea607826e7f9d4a37356539e29"
}

rule MalwareBazaar_Mirai_056_ff27cfd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff27cfd8b3f9b50879b284f7e78df2610622e6c09f47cbee39a62c9dce2d1d5c"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:13:28"
  condition:
    hash.sha256(0, filesize) == "ff27cfd8b3f9b50879b284f7e78df2610622e6c09f47cbee39a62c9dce2d1d5c"
}

rule MalwareBazaar_unknown_057_f09a173d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f09a173d867775c1bd27f71744c8f8efd40d4696ae7019b15b0cc3da4fdaa1cb"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-15 19:12:30"
  condition:
    hash.sha256(0, filesize) == "f09a173d867775c1bd27f71744c8f8efd40d4696ae7019b15b0cc3da4fdaa1cb"
}

rule MalwareBazaar_unknown_058_20339311
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "203393111f9a49f07e9d13a7f8a760926ab94d6f391744575023fbd62be9154d"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-15 19:11:30"
  condition:
    hash.sha256(0, filesize) == "203393111f9a49f07e9d13a7f8a760926ab94d6f391744575023fbd62be9154d"
}

rule MalwareBazaar_Mirai_059_990534a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "990534a0490bd2ee185acebae553087c6c32146e480b751b93fb1988e72b1eab"
    family = "Mirai"
    file_name = "s"
    file_type = "elf"
    first_seen = "2026-12-15 19:11:23"
  condition:
    hash.sha256(0, filesize) == "990534a0490bd2ee185acebae553087c6c32146e480b751b93fb1988e72b1eab"
}

rule MalwareBazaar_Mirai_060_520ed414
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "520ed4148ae34ddf9bee4edf1660a89868b2bb4aa3259e113d7edf1c4318df28"
    family = "Mirai"
    file_name = "s"
    file_type = "elf"
    first_seen = "2026-12-15 19:10:38"
  condition:
    hash.sha256(0, filesize) == "520ed4148ae34ddf9bee4edf1660a89868b2bb4aa3259e113d7edf1c4318df28"
}

rule MalwareBazaar_Mirai_061_84a026b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84a026b7619d3e573e31ada47568cebfb842cf39f0a1b71f7dbfc8b93d93f147"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:10:35"
  condition:
    hash.sha256(0, filesize) == "84a026b7619d3e573e31ada47568cebfb842cf39f0a1b71f7dbfc8b93d93f147"
}

rule MalwareBazaar_unknown_062_40e61197
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5"
    family = "unknown"
    file_name = "40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5"
    file_type = "sh"
    first_seen = "2026-12-15 19:09:55"
  condition:
    hash.sha256(0, filesize) == "40e611972fc96288cc0356bd6f980e27addc767f7bfb97940069666f4e8524d5"
}

rule MalwareBazaar_Mirai_063_d47fa707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d47fa707685fbdf6de88dba410d4cac6d8957d788ed8d41b357e905b68a89451"
    family = "Mirai"
    file_name = "jklmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:09:34"
  condition:
    hash.sha256(0, filesize) == "d47fa707685fbdf6de88dba410d4cac6d8957d788ed8d41b357e905b68a89451"
}

rule MalwareBazaar_Mirai_064_58e62a37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58e62a378db5c83bd5fb2d1641e1debec4242ace36c1cad56ec9e76ca2934039"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-15 19:09:32"
  condition:
    hash.sha256(0, filesize) == "58e62a378db5c83bd5fb2d1641e1debec4242ace36c1cad56ec9e76ca2934039"
}

rule MalwareBazaar_Mirai_065_0827f592
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0827f592181dd79c51e18806b59ace36276f8650a37988f91db623cbd3409d74"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:09:30"
  condition:
    hash.sha256(0, filesize) == "0827f592181dd79c51e18806b59ace36276f8650a37988f91db623cbd3409d74"
}

rule MalwareBazaar_Mirai_066_1bee6be9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1bee6be9dfed462bda6de66d0c79846fd6137fbe25ba1870fcda9a9e272ddd55"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.arc"
    file_type = "elf"
    first_seen = "2026-12-15 19:08:34"
  condition:
    hash.sha256(0, filesize) == "1bee6be9dfed462bda6de66d0c79846fd6137fbe25ba1870fcda9a9e272ddd55"
}

rule MalwareBazaar_Mirai_067_473e12fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "473e12fef90d8175e4c384347df2fc0a91ac8d8970adacffaa45e4c05a43cf11"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:08:32"
  condition:
    hash.sha256(0, filesize) == "473e12fef90d8175e4c384347df2fc0a91ac8d8970adacffaa45e4c05a43cf11"
}

rule MalwareBazaar_Mirai_068_a61b2ca0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a61b2ca05684e8b80ea6521cc5b6336dc911a7e64b53673b8541355057062835"
    family = "Mirai"
    file_name = "jklarm6"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:39"
  condition:
    hash.sha256(0, filesize) == "a61b2ca05684e8b80ea6521cc5b6336dc911a7e64b53673b8541355057062835"
}

rule MalwareBazaar_Mirai_069_b228bebe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b228bebecf34af1706ddbcf1fcf1e41319eb0802a32d1afeed7a811f3de5a839"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:36"
  condition:
    hash.sha256(0, filesize) == "b228bebecf34af1706ddbcf1fcf1e41319eb0802a32d1afeed7a811f3de5a839"
}

rule MalwareBazaar_Mirai_070_4fec0478
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4fec04789585e89a24708540be78292919a2739c4cedf312d6c98f24b4cc8439"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:34"
  condition:
    hash.sha256(0, filesize) == "4fec04789585e89a24708540be78292919a2739c4cedf312d6c98f24b4cc8439"
}

rule MalwareBazaar_Mirai_071_706602cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "706602cc0c53fe7319a1a3e5bfe598b809f743dc705bbe665579af0e9c2892f2"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:32"
  condition:
    hash.sha256(0, filesize) == "706602cc0c53fe7319a1a3e5bfe598b809f743dc705bbe665579af0e9c2892f2"
}

rule MalwareBazaar_Mirai_072_55e0867f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "55e0867fcc214d114b1845edf1afaeb1c8aa520828d1352f9068cf64db2b3875"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-15 19:07:29"
  condition:
    hash.sha256(0, filesize) == "55e0867fcc214d114b1845edf1afaeb1c8aa520828d1352f9068cf64db2b3875"
}

rule MalwareBazaar_Mirai_073_2991b72a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2991b72ade40a611056d9db02b0e18b2b152a134203dde638f3e045769213b26"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-15 19:06:33"
  condition:
    hash.sha256(0, filesize) == "2991b72ade40a611056d9db02b0e18b2b152a134203dde638f3e045769213b26"
}

rule MalwareBazaar_Mirai_074_92de5ac9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92de5ac9941e451ea2b18d0405e1366d875eea3d7ad561f372924ca081ddd23e"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.i686"
    file_type = "elf"
    first_seen = "2026-12-15 19:06:30"
  condition:
    hash.sha256(0, filesize) == "92de5ac9941e451ea2b18d0405e1366d875eea3d7ad561f372924ca081ddd23e"
}

rule MalwareBazaar_Mirai_075_45058aff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45058aff329ab78dc04b7c6ee76c4fdff332c9be7609fcdabbf314437a767b03"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:40"
  condition:
    hash.sha256(0, filesize) == "45058aff329ab78dc04b7c6ee76c4fdff332c9be7609fcdabbf314437a767b03"
}

rule MalwareBazaar_Mirai_076_70ca1492
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70ca1492e305658937707d99ed44a74140024edd551a229fcea97ede5de540d7"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:37"
  condition:
    hash.sha256(0, filesize) == "70ca1492e305658937707d99ed44a74140024edd551a229fcea97ede5de540d7"
}

rule MalwareBazaar_VisionBot_077_841becec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "841bececcbf6797007e6d41a788d1944ae128fffa1b5202686b58ee01ecf8467"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:34"
  condition:
    hash.sha256(0, filesize) == "841bececcbf6797007e6d41a788d1944ae128fffa1b5202686b58ee01ecf8467"
}

rule MalwareBazaar_unknown_078_d6c7fc4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032"
    family = "unknown"
    file_name = "d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032"
    file_type = "exe"
    first_seen = "2026-12-15 19:05:22"
  condition:
    hash.sha256(0, filesize) == "d6c7fc4b8519b30360aa8cc016182e3435405d78bf55c324970213ace75da032"
}

rule MalwareBazaar_unknown_079_7f71ee3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430"
    family = "unknown"
    file_name = "7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:17"
  condition:
    hash.sha256(0, filesize) == "7f71ee3aa3861cae62ac5a8b54d0483436b871bdf4627e21bc836a299b51e430"
}

rule MalwareBazaar_unknown_080_f5e56081
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5"
    family = "unknown"
    file_name = "f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5"
    file_type = "sh"
    first_seen = "2026-12-15 19:05:08"
  condition:
    hash.sha256(0, filesize) == "f5e560813e7c0a2af7bf3325c6786a25fcab52a65fb2cc1d1ef8d9b9e6b676a5"
}

rule MalwareBazaar_Mirai_081_86a1d707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427"
    family = "Mirai"
    file_name = "86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427"
    file_type = "elf"
    first_seen = "2026-12-15 19:05:04"
  condition:
    hash.sha256(0, filesize) == "86a1d70718b969c2974a03a25269bebe78e64a22b74656a781815d6602c54427"
}

rule MalwareBazaar_unknown_082_c13ba8b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641"
    family = "unknown"
    file_name = "c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:58"
  condition:
    hash.sha256(0, filesize) == "c13ba8b3ec5a5ce10e613654f7e27aff13e91b2d7a7360e85de1cc90bf5cd641"
}

rule MalwareBazaar_CatStorm_083_15943de8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6"
    family = "CatStorm"
    file_name = "15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:52"
  condition:
    hash.sha256(0, filesize) == "15943de893c700cd17366a237eb6ff5b21e08c4895e26665f74de3e8c84940c6"
}

rule MalwareBazaar_Mirai_084_6bae3342
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4"
    family = "Mirai"
    file_name = "6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:46"
  condition:
    hash.sha256(0, filesize) == "6bae33421670f867f625f0ce547604be74ed984f74fdd1381feaad6936f9f2d4"
}

rule MalwareBazaar_unknown_085_0909daaf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76"
    family = "unknown"
    file_name = "0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:43"
  condition:
    hash.sha256(0, filesize) == "0909daaf0498e962b1a67d33a3e2000564d8b52cd391469dbce2dbd9f8f54f76"
}

rule MalwareBazaar_Mirai_086_7b284e72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b284e72b6419cb558bbbe97d070e80f3a2e971b65ee8aee7bc67da0b127e9ba"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.ppc"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:42"
  condition:
    hash.sha256(0, filesize) == "7b284e72b6419cb558bbbe97d070e80f3a2e971b65ee8aee7bc67da0b127e9ba"
}

rule MalwareBazaar_Mirai_087_227b822a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "227b822abd7f29b653ab459eeb84b0323e188b40a39c527e8af29ff9f3136d6c"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:39"
  condition:
    hash.sha256(0, filesize) == "227b822abd7f29b653ab459eeb84b0323e188b40a39c527e8af29ff9f3136d6c"
}

rule MalwareBazaar_Mirai_088_5cecd543
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cecd543007d3e3de38ef2d9f27c5f16489ab914f5a90d4242bc4b15a8f715c9"
    family = "Mirai"
    file_name = "MMaaRRiiOisecTanee.sh4"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:37"
  condition:
    hash.sha256(0, filesize) == "5cecd543007d3e3de38ef2d9f27c5f16489ab914f5a90d4242bc4b15a8f715c9"
}

rule MalwareBazaar_unknown_089_6e518e19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3"
    family = "unknown"
    file_name = "6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:36"
  condition:
    hash.sha256(0, filesize) == "6e518e193e471e6c9cf08b7e717ea5a84deb3aaf97179caf25436a5c04d939f3"
}

rule MalwareBazaar_Mirai_090_8eef645a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8eef645aacc8ba29524ab7cc9e3ca1d94a841861bab29b6d1b62f9f702b3f6b7"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:34"
  condition:
    hash.sha256(0, filesize) == "8eef645aacc8ba29524ab7cc9e3ca1d94a841861bab29b6d1b62f9f702b3f6b7"
}

rule MalwareBazaar_Mirai_091_c9959f72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9959f720736dd07935b3a2915593e80dacb87c9277eba47e2a5c7e9ac92382c"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:32"
  condition:
    hash.sha256(0, filesize) == "c9959f720736dd07935b3a2915593e80dacb87c9277eba47e2a5c7e9ac92382c"
}

rule MalwareBazaar_unknown_092_cb6ae0d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb"
    family = "unknown"
    file_name = "cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:32"
  condition:
    hash.sha256(0, filesize) == "cb6ae0d99c918e274432ccc5228c30fc7fbd976e8c829c1c0a7ef21a245e3bbb"
}

rule MalwareBazaar_unknown_093_c07da242
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b"
    family = "unknown"
    file_name = "c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:28"
  condition:
    hash.sha256(0, filesize) == "c07da242b5caa9df2490e2648922db4ab8d78355b0043fa8b19b21608a5e837b"
}

rule MalwareBazaar_Gafgyt_094_261a1d52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf"
    family = "Gafgyt"
    file_name = "261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:24"
  condition:
    hash.sha256(0, filesize) == "261a1d52516bf324f097fb72faadd2eb42d40c0e671893b8bccc842d8707c4bf"
}

rule MalwareBazaar_Mirai_095_3fa93503
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345"
    family = "Mirai"
    file_name = "3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:18"
  condition:
    hash.sha256(0, filesize) == "3fa935033b79bbb32cab6502c19db5196ea43116565f82cde4d8a0e66cad1345"
}

rule MalwareBazaar_Mirai_096_88d7ceee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191"
    family = "Mirai"
    file_name = "88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:14"
  condition:
    hash.sha256(0, filesize) == "88d7ceee69cb6fed8ca4d84cd830e4e8df278b8db73af2a414234d337a1d5191"
}

rule MalwareBazaar_unknown_097_a6766a5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be"
    family = "unknown"
    file_name = "a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be"
    file_type = "sh"
    first_seen = "2026-12-15 19:04:08"
  condition:
    hash.sha256(0, filesize) == "a6766a5b28d79a89c43eb731269b7f634431e72c133c29ca2378d33db643b9be"
}

rule MalwareBazaar_Mirai_098_86efa61a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f"
    family = "Mirai"
    file_name = "86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:04"
  condition:
    hash.sha256(0, filesize) == "86efa61ab2b32501e1d24084a0b31b320ce00eaa6238d2127e84607880d7c64f"
}

rule MalwareBazaar_Mirai_099_f1c33d58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1"
    family = "Mirai"
    file_name = "f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:02"
  condition:
    hash.sha256(0, filesize) == "f1c33d58d7c93abc3fd55268861c0233956f83b682f4d9894dd350af2085c7f1"
}

rule MalwareBazaar_unknown_100_b7de36c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b"
    family = "unknown"
    file_name = "b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b"
    file_type = "elf"
    first_seen = "2026-12-15 19:04:00"
  condition:
    hash.sha256(0, filesize) == "b7de36c48f4c8b08a256200f3d6ccf20b9aade3219e356563a5ec3f12db78d7b"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
