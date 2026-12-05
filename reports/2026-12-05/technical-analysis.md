# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-05

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 636 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 636 |
| Unique family labels | 8 |
| Unique file types | 9 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 79 |
| Prometei | 9 |
| Mirai | 6 |
| HijackLoader | 2 |
| RemusStealer | 1 |
| CoinMiner | 1 |
| GhostPulse | 1 |
| VShell | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| zip | 37 |
| elf | 33 |
| exe | 13 |
| macho | 10 |
| sh | 3 |
| dll | 1 |
| 7z | 1 |
| tar | 1 |
| msi | 1 |

## Per-Sample Analysis

### Sample 1: `6a12eaab4e269bd0`

| Field | Value |
|---|---|
| SHA-256 | `6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-05 07:52:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a15defafb31a3f338614a2ae6c11ac35` |
| SHA-1 | `4deac7d2eb917f2d72fb5aa4784063fbb753deb2` |
| SHA-256 | `6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018` |
| SHA3-384 | `314611ea4bb7ade7cea87cee326209f82545232f1b807df8c0ea4d58862d21c8c3c4ede9675cac64ac36fba458cf57de` |
| TLSH | `T12E546C43F7114FA2C21CA27105F789459EEB26930BF1C9D69379DA1676207983C2FFA8` |
| SSDEEP | `6144:25pbMVDI4h7BpfDe880L5Jvzgj9ikWENse0er:qaFIoXDfPfe0a` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_001_6a12eaab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-05 07:52:04"
  condition:
    hash.sha256(0, filesize) == "6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018"
}
```

### Sample 2: `981ab3c09faaace2`

| Field | Value |
|---|---|
| SHA-256 | `981ab3c09faaace25f7087995560864bc544a65ef42a6e0c84a6dcfa2dcf4799` |
| Family label | `unknown` |
| File name | `bin` |
| File type | `elf` |
| First seen | `2026-12-05 07:48:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b104b34b260002a848892a687320c9d` |
| SHA-1 | `8ca0d7aa6792baec9af32b5e0e47e4d24a2cdb9f` |
| SHA-256 | `981ab3c09faaace25f7087995560864bc544a65ef42a6e0c84a6dcfa2dcf4799` |
| SHA3-384 | `2a88846b28f63c7cb62ff77e0731dfbcd9891a2695560a175883e98763777ba0ae4d5a3e3122a70860a6aa9e3fcf4b2b` |
| TLSH | `T1D7563A47F85091A9C0EED130C666D293BA717C884B3027D36B50FBB92B77BD4AA79314` |
| TELFHASH | `t1b9b2deb45bbc70f1a666ca66f3b27074d63718b453e574b1403bbc52efa0e481ca6827` |
| GIMPHASH | `e97984d0baba8e4dc39549c23bfc2f8cfff87e78a891021a6ba7037fb4629327` |
| SSDEEP | `49152:hNStArb/TRvO90dL3BmAFd4A64nsfJntzjsZLBGUEZwzfZFM6Bn2q1vf467jY0j1:8tzSEj6Z1FfVju+7EcyX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_981ab3c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "981ab3c09faaace25f7087995560864bc544a65ef42a6e0c84a6dcfa2dcf4799"
    family = "unknown"
    file_name = "bin"
    file_type = "elf"
    first_seen = "2026-12-05 07:48:11"
  condition:
    hash.sha256(0, filesize) == "981ab3c09faaace25f7087995560864bc544a65ef42a6e0c84a6dcfa2dcf4799"
}
```

### Sample 3: `99ba7049ce11d496`

| Field | Value |
|---|---|
| SHA-256 | `99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b` |
| Family label | `unknown` |
| File name | `Linux64` |
| File type | `elf` |
| First seen | `2026-12-05 07:48:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d11a798d11926b7d76d911350d7aa89c` |
| SHA-1 | `9a2160f9b7ef0eaaeee7e7ae3c228bc2d6cbecc7` |
| SHA-256 | `99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b` |
| SHA3-384 | `0b7b9b22468f45f2d305e3b1b7fe288de27366819cbd09d6fe3a1438eee133eb7a5df28d9fbf6974b30e5cdcf9a34691` |
| TLSH | `T1D35533B10CB9ABB0FB729A7C3C1125902152B1EB329B0D71318D8465C6DB0F6DF9976D` |
| SSDEEP | `24576:tx4bZ6fP+wgsYnL136bzhgLVwspHCd/4+62cYygADpct9:tx/+fh36JyEYvYy9yr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_99ba7049
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b"
    family = "unknown"
    file_name = "Linux64"
    file_type = "elf"
    first_seen = "2026-12-05 07:48:04"
  condition:
    hash.sha256(0, filesize) == "99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b"
}
```

### Sample 4: `f8b5d24d686258a7`

| Field | Value |
|---|---|
| SHA-256 | `f8b5d24d686258a75875ac6ad906c26c5e2f6eecb0acfb90bd4f8f7790b7b647` |
| Family label | `RemusStealer` |
| File name | `launcher.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:36:49` |
| Reporter | `user35335` |
| Tags | `exe, RemusStealer, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04bb0114174a9bf8d4a27ec9b7726f17` |
| SHA-1 | `9529217ffbd509fc0f9a117e60d53a2be821fb8e` |
| SHA-256 | `f8b5d24d686258a75875ac6ad906c26c5e2f6eecb0acfb90bd4f8f7790b7b647` |
| SHA3-384 | `0594cbc2f17f66dc2048b9ef7d972390f55f10a0f2de3d28b1bc5017e019e5909003af264e966ab91b0785aadb409d9d` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T18F962A07BB8040E8E8A6EE34C5670722B669FC49C73173932E645AB46F357C2BB75B14` |
| SSDEEP | `49152:evXjiYFTTw0mEKChAtc+k1cYkXorqxVhy45gB87itGfcA/:WzmRfu+k1pYzzoP2cC` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_004_f8b5d24d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8b5d24d686258a75875ac6ad906c26c5e2f6eecb0acfb90bd4f8f7790b7b647"
    family = "RemusStealer"
    file_name = "launcher.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:36:49"
  condition:
    hash.sha256(0, filesize) == "f8b5d24d686258a75875ac6ad906c26c5e2f6eecb0acfb90bd4f8f7790b7b647"
}
```

### Sample 5: `8a445c2e44d28088`

| Field | Value |
|---|---|
| SHA-256 | `8a445c2e44d280886d97ef30892e9b348450d417243e5ce09c8f9040d98e3bd5` |
| Family label | `unknown` |
| File name | `glaicer.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:36:11` |
| Reporter | `user35335` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9a858223e5c8aa23b31a75965e97ce20` |
| SHA-1 | `da46663fe68f3d624704152bf273919237b23181` |
| SHA-256 | `8a445c2e44d280886d97ef30892e9b348450d417243e5ce09c8f9040d98e3bd5` |
| SHA3-384 | `e3208eaa5caa64681e961d99b17d35da6149b7d32a44a945f0ff83bd896277afb4aea2cad51765d595c447c600127715` |
| IMPHASH | `e1843695385edf6e12e9e5190e1647b4` |
| TLSH | `T120E623F6A4C572F4C9D34B80624B1BCE71E1B01E85AB692D3BC72C429931E97468DE37` |
| SSDEEP | `393216:Hi9BdalBanl0BSzUXdCCROnrwoWmueSbLhA:Hi9WcxUXdCCIrJP2HhA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_8a445c2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a445c2e44d280886d97ef30892e9b348450d417243e5ce09c8f9040d98e3bd5"
    family = "unknown"
    file_name = "glaicer.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:36:11"
  condition:
    hash.sha256(0, filesize) == "8a445c2e44d280886d97ef30892e9b348450d417243e5ce09c8f9040d98e3bd5"
}
```

### Sample 6: `3798ee1131b4294b`

| Field | Value |
|---|---|
| SHA-256 | `3798ee1131b4294bb8e79b7377c881aa0c34d3686e66a5ce30c538061200b86b` |
| Family label | `unknown` |
| File name | `macho_3798ee1131b4.bin` |
| File type | `macho` |
| First seen | `2026-12-05 07:29:31` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dbc395ee10b2c5ead1b1b357f886d02` |
| SHA-1 | `c1b1309720df771630db608ece5c03609ab67ba5` |
| SHA-256 | `3798ee1131b4294bb8e79b7377c881aa0c34d3686e66a5ce30c538061200b86b` |
| SHA3-384 | `308834f6425b6470ff6dedb46ccad81468156c138a21b34eb0ccb2981cb8a6857db5a257ce14d29a965694e399047bbb` |
| TLSH | `T17A4622244A772227E1421130BC214F99A99067A2590DBEF35B35D31A6C3A7DFE5BF332` |
| SSDEEP | `49152:YPEE6Mqlym+sSfwlExSGDBR+BrotFN4gdVf4ZllbhZTHUrG+im+CefcF45SGjBrn:YPEE6Mqp3/39` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_3798ee11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3798ee1131b4294bb8e79b7377c881aa0c34d3686e66a5ce30c538061200b86b"
    family = "unknown"
    file_name = "macho_3798ee1131b4.bin"
    file_type = "macho"
    first_seen = "2026-12-05 07:29:31"
  condition:
    hash.sha256(0, filesize) == "3798ee1131b4294bb8e79b7377c881aa0c34d3686e66a5ce30c538061200b86b"
}
```

### Sample 7: `c61b5421cf545d98`

| Field | Value |
|---|---|
| SHA-256 | `c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15` |
| Family label | `CoinMiner` |
| File name | `c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15` |
| File type | `exe` |
| First seen | `2026-12-05 07:25:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e9300c538ef013610284b0c3a352a867` |
| SHA-1 | `e8620de75077d47d1fe4cd56926a5ee53ee5e158` |
| SHA-256 | `c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15` |
| SHA3-384 | `f3db059e9fd2c024daf8a659f2099e3bbf778c4f4cb7c68e068ee23b766a548ee434427e2d1ee452131de8fe936c2fa3` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T11D552211B5C1C0B2C036243818F5C6B5A53DBD715B2A869FA3A87E795F303D1263A9EE` |
| SSDEEP | `24576:R3oCTWeZPEfxnW9yFdNM+lu8n5bpGLIe1hdp1YdGrksfC3fTItkgbVUb:R3XTWsOBDNQ2iselXOfTITJq` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_007_c61b5421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15"
    family = "CoinMiner"
    file_name = "c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15"
    file_type = "exe"
    first_seen = "2026-12-05 07:25:47"
  condition:
    hash.sha256(0, filesize) == "c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15"
}
```

### Sample 8: `5563e7cfbc5abe2d`

| Field | Value |
|---|---|
| SHA-256 | `5563e7cfbc5abe2d863ae7e03399dfbc0aeb82fe2a45eda526d22ddb68eb44b9` |
| Family label | `unknown` |
| File name | `ElysiumExecutor.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:25:34` |
| Reporter | `user35335` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a4de7531467ba7323ff7a6e06111c81d` |
| SHA-1 | `d4273b47856e8895d9648cfa4b95a242121997ba` |
| SHA-256 | `5563e7cfbc5abe2d863ae7e03399dfbc0aeb82fe2a45eda526d22ddb68eb44b9` |
| SHA3-384 | `cf8150b09ef54bbfea4649bbd2e30d104953983b1b669278d29d8590690cbe7bf59460f26b896a3e4e42bdd96f1bf19b` |
| IMPHASH | `504042df2f9c9491aa349084013cb13d` |
| TLSH | `T18D1768811EC1D685E038B92DB38E2BA76853172762DDB6C0B943F79B32104B9DD27DC6` |
| SSDEEP | `393216:QPYWkXlI6YIK9G8TLhWhTIJ+5TjShFJAT:QwWUI6Std4M0j2a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_5563e7cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5563e7cfbc5abe2d863ae7e03399dfbc0aeb82fe2a45eda526d22ddb68eb44b9"
    family = "unknown"
    file_name = "ElysiumExecutor.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:25:34"
  condition:
    hash.sha256(0, filesize) == "5563e7cfbc5abe2d863ae7e03399dfbc0aeb82fe2a45eda526d22ddb68eb44b9"
}
```

### Sample 9: `e7cee6cf1f0a1ed4`

| Field | Value |
|---|---|
| SHA-256 | `e7cee6cf1f0a1ed466ecf7484ad6814f7051a930e6cd535e52165fdd5c7aa430` |
| Family label | `unknown` |
| File name | `77.164.222.37` |
| File type | `sh` |
| First seen | `2026-12-05 07:21:21` |
| Reporter | `PixelSlimepup` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6442072caf254c2862df5401d9732bd2` |
| SHA-1 | `84e7a3bb2b222ec75e0833bda895eb1bcdb11c0f` |
| SHA-256 | `e7cee6cf1f0a1ed466ecf7484ad6814f7051a930e6cd535e52165fdd5c7aa430` |
| SHA3-384 | `479f3b78b4a59ce444786582310b4c9dbc72a230fbb64a2c3730cf0064512e71012009d2e01dfd88243daa0624f9a573` |
| TLSH | `T17ED11CE2B9358D2339CC857CB68D55A56AC3C9AB04A4BA00A48BFE343F1C408F15AB75` |
| SSDEEP | `96:DO+q82lEBQjAciI+blb6vOoo5ayb1vT+H:CDZx6IOl6s1bxTq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_e7cee6cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7cee6cf1f0a1ed466ecf7484ad6814f7051a930e6cd535e52165fdd5c7aa430"
    family = "unknown"
    file_name = "77.164.222.37"
    file_type = "sh"
    first_seen = "2026-12-05 07:21:21"
  condition:
    hash.sha256(0, filesize) == "e7cee6cf1f0a1ed466ecf7484ad6814f7051a930e6cd535e52165fdd5c7aa430"
}
```

### Sample 10: `b674b65f33304510`

| Field | Value |
|---|---|
| SHA-256 | `b674b65f33304510578072725763ca582484f5a6b036591373a9bf3ce17f1b20` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 07:10:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e075d7dd74fe45565c08d80b7eb129a9` |
| SHA-1 | `465534ace2b7161c0befa60be65b7a4518bd2b5b` |
| SHA-256 | `b674b65f33304510578072725763ca582484f5a6b036591373a9bf3ce17f1b20` |
| SHA3-384 | `1c431aa4640694758a3a67645f0af4c68520698817f4a37e8eaf537c520097e596f2373d75b3f79bdfabbb22882b7d8d` |
| TLSH | `T178556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSM:SDjxB4m5n8XlaPWi+d+a4TjxQP4m` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_010_b674b65f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b674b65f33304510578072725763ca582484f5a6b036591373a9bf3ce17f1b20"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:10:05"
  condition:
    hash.sha256(0, filesize) == "b674b65f33304510578072725763ca582484f5a6b036591373a9bf3ce17f1b20"
}
```

### Sample 11: `8d33bdc2a556a787`

| Field | Value |
|---|---|
| SHA-256 | `8d33bdc2a556a787b505944bc8f4da64bc71a057dd3b27356c9ff270baf39b82` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 07:05:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f82ed26b77273d605f225955a01596aa` |
| SHA-1 | `538eb590ad3b331cd97e6b0f313665b3cd1f97d6` |
| SHA-256 | `8d33bdc2a556a787b505944bc8f4da64bc71a057dd3b27356c9ff270baf39b82` |
| SHA3-384 | `426291ba5d756e3acc4a1396a7045846b8f373a90ee7b69cab0f113b6b5bd86ba853bb8ca8a66b23b2f623474dfc4e9d` |
| TLSH | `T1DC556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSy:SDjxB4m5n8XlaPWi+d+a4TjxQP4I` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_011_8d33bdc2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d33bdc2a556a787b505944bc8f4da64bc71a057dd3b27356c9ff270baf39b82"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:05:04"
  condition:
    hash.sha256(0, filesize) == "8d33bdc2a556a787b505944bc8f4da64bc71a057dd3b27356c9ff270baf39b82"
}
```

### Sample 12: `28391f633dc27a6c`

| Field | Value |
|---|---|
| SHA-256 | `28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9` |
| Family label | `unknown` |
| File name | `28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:02:37` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6cabd0af6dcdd63fc21711087f0bbdf3` |
| SHA-1 | `3e88bb51ca39680e040fd8a24bbb9079e5bab2bd` |
| SHA-256 | `28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9` |
| SHA3-384 | `6cdd31640e46f40dfe118167e58462db06de39a247a2499be8d571da7998c5657ec17e72ef3fcde757377bb96b9fc9ca` |
| IMPHASH | `1dc7e7f6f98d4a0caa1d9bdd16fa60cb` |
| TLSH | `T1AFC37C01B9C1C471D8B619324878DEB58A3DF8700F649EDB73D815B99F346C0AA39B6B` |
| SSDEEP | `3072:KoRJZXL4MmvqeyvH7GyF3CqQk6p2CdkQwYhHDIsS/FcGu:Lf7Nm6Z3vgp2C2c1O5u` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_28391f63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9"
    family = "unknown"
    file_name = "28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:02:37"
  condition:
    hash.sha256(0, filesize) == "28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9"
}
```

### Sample 13: `d9653efe310d1982`

| Field | Value |
|---|---|
| SHA-256 | `d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d` |
| Family label | `unknown` |
| File name | `d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d.exe` |
| File type | `dll` |
| First seen | `2026-12-05 07:02:31` |
| Reporter | `Tuxxin` |
| Tags | `dll, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76b279baab4f8158e422d95d109b4327` |
| SHA-1 | `f4de27e03a6dc6ba7bb48b6697dee3f21a3fe112` |
| SHA-256 | `d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d` |
| SHA3-384 | `060586316baaec1159e188c610ab3153096ecded25b824bd2281f074b7622dc7010155f7ef7cf0269eaee8c169ebb2f6` |
| IMPHASH | `5d2aa8fa1c50c5dccce5cdad67fa9bd7` |
| TLSH | `T14E45AE40BAE684B0E06D35747A3AB76F48BE35504F2888DBB7C8169D1F60AC115FB71B` |
| SSDEEP | `24576:eHdPf7c2+f2S1U3wj1Mqw4vaylJyOaiu9saRrroXTi89kq30:exfoitKazF9YXTi8T3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_d9653efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d"
    family = "unknown"
    file_name = "d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d.exe"
    file_type = "dll"
    first_seen = "2026-12-05 07:02:31"
  condition:
    hash.sha256(0, filesize) == "d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d"
}
```

### Sample 14: `05f4ba87ed91247f`

| Field | Value |
|---|---|
| SHA-256 | `05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d` |
| Family label | `unknown` |
| File name | `05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:01:38` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16c7982279059b7e19e2a6908d87060f` |
| SHA-1 | `96e17c1256cf13e9ca870d5d18c545119518fafb` |
| SHA-256 | `05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d` |
| SHA3-384 | `dd7c43fdb2ee7d7b8f2981b15d85b31932dddaaaaf78c7653c72750b89fd5434c89dbcf82c48148462aa6b5ffe966542` |
| IMPHASH | `1dc7e7f6f98d4a0caa1d9bdd16fa60cb` |
| TLSH | `T151C37C40B9C2C472D8B619314878DEB58A3DF8700F649EDB739815B95F346C0AA39F6B` |
| SSDEEP | `3072:AoRJRvLFUm/ieyvnbuyF3CzAk6p2CdkQwYhHx3qVfHc2r:dHzqmCR3+Qp2C2c1Apr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_05f4ba87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d"
    family = "unknown"
    file_name = "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:01:38"
  condition:
    hash.sha256(0, filesize) == "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d"
}
```

### Sample 15: `12e81f72f9cf7fc1`

| Field | Value |
|---|---|
| SHA-256 | `12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29` |
| Family label | `unknown` |
| File name | `12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:01:30` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6ca0617085b1d79efeea9db7bfc591e7` |
| SHA-1 | `4ff8b02e7f79224518a4d550412307ca9b96c629` |
| SHA-256 | `12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29` |
| SHA3-384 | `36aee318e89dad419f493668dea1e2af2164b353f85d97f2865f0dbbf78dc860238ff1b5dab35ff8122608718db0103a` |
| IMPHASH | `1dc7e7f6f98d4a0caa1d9bdd16fa60cb` |
| TLSH | `T11FC37C01B9C1C471D8B619324878DEB58A3DF8700F649EDB73D815B95F346C0AA39B6B` |
| SSDEEP | `3072:joRJZXL4MmvqeyvH7GyF3CqQk6p2CdkQwYhHDIsS/mcGu:8f7Nm6Z3vgp2C2c1R5u` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_12e81f72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29"
    family = "unknown"
    file_name = "12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:01:30"
  condition:
    hash.sha256(0, filesize) == "12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29"
}
```

### Sample 16: `053229edcf1fdc9d`

| Field | Value |
|---|---|
| SHA-256 | `053229edcf1fdc9de7a2eb2449b9ab9d0be10eec44d756e017ec97d53f2da27a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 07:01:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e634b5c2e9a26dc73c85bd64cbdda6dd` |
| SHA-1 | `9d90f7da80a172900a17b28b024d8d703159d0d8` |
| SHA-256 | `053229edcf1fdc9de7a2eb2449b9ab9d0be10eec44d756e017ec97d53f2da27a` |
| SHA3-384 | `b77db461530559526e0973a7d112fb32e8e6af38b45be98cba1344a648bf051a7a4cfdd5833e971299682a8bba082995` |
| TLSH | `T142556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSS:SDjxB4m5n8XlaPWi+d+a4TjxQP4I` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_016_053229ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "053229edcf1fdc9de7a2eb2449b9ab9d0be10eec44d756e017ec97d53f2da27a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:01:04"
  condition:
    hash.sha256(0, filesize) == "053229edcf1fdc9de7a2eb2449b9ab9d0be10eec44d756e017ec97d53f2da27a"
}
```

### Sample 17: `e84ae7f2a73c9aad`

| Field | Value |
|---|---|
| SHA-256 | `e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c` |
| Family label | `unknown` |
| File name | `e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c.exe` |
| File type | `exe` |
| First seen | `2026-12-05 07:00:16` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f19ebcc101718a31612dabb6a5c1b71b` |
| SHA-1 | `1cb22c62239d899972c94e0895993a8df8550a20` |
| SHA-256 | `e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c` |
| SHA3-384 | `2ba5fb2b96867c3cc6333356846c271a65c956b43ecfdd48de4a797938f08867997a964e3b4bf7d6ad977c865605f223` |
| IMPHASH | `84b72457f0d50e8ebd3197e535e583df` |
| TLSH | `T114B59D00B9E784B1D06B27B07A76A75B487E34180FF484D777CC26886FA05D256B3B7A` |
| SSDEEP | `49152:W2hv4n+bQvVUm3mXJLxfoitKazF9YXTi8T3DcgkQ:3Qv2nZH/YXTi8O` |
| ICON-DHASH | `d2d2c4d496d0f4e0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_e84ae7f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c"
    family = "unknown"
    file_name = "e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:00:16"
  condition:
    hash.sha256(0, filesize) == "e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c"
}
```

### Sample 18: `7d2b3be0719880bf`

| Field | Value |
|---|---|
| SHA-256 | `7d2b3be0719880bf394b65bf706d94fb38e3629694caaefdf0778c9afabdf927` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 07:00:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7d1d453743a84ff33a8b1d67b3bbd2e` |
| SHA-1 | `e0dd8de45af40b559c75c77bbfc80786ec027ee0` |
| SHA-256 | `7d2b3be0719880bf394b65bf706d94fb38e3629694caaefdf0778c9afabdf927` |
| SHA3-384 | `c73be7b13b19e3c2d326ea733e4939eb3ec46986151bf9cc49f27515327685562a8b08a7c0557b81c0911a8d22cd3363` |
| TLSH | `T1C6556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSA:SDjxB4m5n8XlaPWi+d+a4TjxQP4q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_018_7d2b3be0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d2b3be0719880bf394b65bf706d94fb38e3629694caaefdf0778c9afabdf927"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:00:04"
  condition:
    hash.sha256(0, filesize) == "7d2b3be0719880bf394b65bf706d94fb38e3629694caaefdf0778c9afabdf927"
}
```

### Sample 19: `fe1909c0b51cbf4f`

| Field | Value |
|---|---|
| SHA-256 | `fe1909c0b51cbf4fdcf707dc74fe9c18afaeb5ea1ba47481184c771a018118f2` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 06:58:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e96b4e64cd96900f39f88befd41ab4e8` |
| SHA-1 | `3fa42c72043b4faaa90a7e575664a3279a52537e` |
| SHA-256 | `fe1909c0b51cbf4fdcf707dc74fe9c18afaeb5ea1ba47481184c771a018118f2` |
| SHA3-384 | `7739222950c54071479f4829c9e3b59c34b39f556e92f4489b9e8fa90e37ff6d2f084c3adcad55eb81764c0368f37f44` |
| TLSH | `T1C2556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSe:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_019_fe1909c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe1909c0b51cbf4fdcf707dc74fe9c18afaeb5ea1ba47481184c771a018118f2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:58:04"
  condition:
    hash.sha256(0, filesize) == "fe1909c0b51cbf4fdcf707dc74fe9c18afaeb5ea1ba47481184c771a018118f2"
}
```

### Sample 20: `dd5c48c3e294c500`

| Field | Value |
|---|---|
| SHA-256 | `dd5c48c3e294c5006a9fc8ff26346428b23510f8b1832311597ab5cf631b7a72` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 06:54:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46e829ca4ef3984d936bad290be48b69` |
| SHA-1 | `3d9d0483953a119962e27b3e16d69a3038909f02` |
| SHA-256 | `dd5c48c3e294c5006a9fc8ff26346428b23510f8b1832311597ab5cf631b7a72` |
| SHA3-384 | `2feb394d325fbad6e79ad9e96bc896556f031e856814babe57fb54ab97d1e47028fc915aa669e0863d5d73feb805222a` |
| TLSH | `T10F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSo:SDjxB4m5n8XlaPWi+d+a4TjxQP46` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_020_dd5c48c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd5c48c3e294c5006a9fc8ff26346428b23510f8b1832311597ab5cf631b7a72"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:54:07"
  condition:
    hash.sha256(0, filesize) == "dd5c48c3e294c5006a9fc8ff26346428b23510f8b1832311597ab5cf631b7a72"
}
```

### Sample 21: `922e4a1c947c7ab5`

| Field | Value |
|---|---|
| SHA-256 | `922e4a1c947c7ab53ae7b9671d70c23480f1ced48d2ee996f50d7dfbbb397d35` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 06:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c2950394b98f6253265aec6d8f2eab2` |
| SHA-1 | `32ca1ceaa70de6f937ce35a97c9a8d9c6dcfc457` |
| SHA-256 | `922e4a1c947c7ab53ae7b9671d70c23480f1ced48d2ee996f50d7dfbbb397d35` |
| SHA3-384 | `1c3418661d494210f1ccc3e0dded21d5f0962ee891dee0390d5eec21d5de8f15cfb29a44c443907f5a3ef336484b742e` |
| TLSH | `T168556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSd:SDjxB4m5n8XlaPWi+d+a4TjxQP4n` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_021_922e4a1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "922e4a1c947c7ab53ae7b9671d70c23480f1ced48d2ee996f50d7dfbbb397d35"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:54:04"
  condition:
    hash.sha256(0, filesize) == "922e4a1c947c7ab53ae7b9671d70c23480f1ced48d2ee996f50d7dfbbb397d35"
}
```

### Sample 22: `97514567bbc0ad4c`

| Field | Value |
|---|---|
| SHA-256 | `97514567bbc0ad4c55c78ad00252e166a5a0981221692e33b59d6d7efd84639f` |
| Family label | `unknown` |
| File name | `package_utilityV1.99_patched.exe` |
| File type | `exe` |
| First seen | `2026-12-05 06:42:21` |
| Reporter | `user35335` |
| Tags | `de-pumped, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2a66bc207b5d5ce6918337e6e987ffbc` |
| SHA-1 | `f6f6b62977c63cc7c95220ba26a4dc562028e8b2` |
| SHA-256 | `97514567bbc0ad4c55c78ad00252e166a5a0981221692e33b59d6d7efd84639f` |
| SHA3-384 | `47bc7341bdb6c3de067cd5d30be6a79aef0708be5779552c842c5538f77b04660e3bb9323d0ba4f253b1dd3e151f8681` |
| IMPHASH | `c4cf0159761dd2677476e4fc0b467c98` |
| TLSH | `T15AC53368DA117AE4C768C3BAA8DB7238F2F7F4590424ABA70748D532CC11B936DDDD09` |
| SSDEEP | `49152:4yyCOYStCNfUkraHDib8a+w9ssmmNCA7K3fuNCR0mK9ESXu3qLaD8:GClNfhY08eBmmNL7KAHlDEqLaD8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_97514567
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97514567bbc0ad4c55c78ad00252e166a5a0981221692e33b59d6d7efd84639f"
    family = "unknown"
    file_name = "package_utilityV1.99_patched.exe"
    file_type = "exe"
    first_seen = "2026-12-05 06:42:21"
  condition:
    hash.sha256(0, filesize) == "97514567bbc0ad4c55c78ad00252e166a5a0981221692e33b59d6d7efd84639f"
}
```

### Sample 23: `5a566d27f8244dc2`

| Field | Value |
|---|---|
| SHA-256 | `5a566d27f8244dc2defc15fe0d8a6eedd712242c71b18fe6e9d028e59ecc37be` |
| Family label | `unknown` |
| File name | `agent-linux-amd64` |
| File type | `elf` |
| First seen | `2026-12-05 06:41:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6d5b060886683502c7d077a1334d868` |
| SHA-1 | `08073a813cd4672223218d0666c065b30959eaa8` |
| SHA-256 | `5a566d27f8244dc2defc15fe0d8a6eedd712242c71b18fe6e9d028e59ecc37be` |
| SHA3-384 | `23d075f135a4b7b5b260958e8011b76f7a6ed47003954f2f81acb8ec733835ce2e6dddd7ea4764e9d7daa0d8120a8577` |
| TLSH | `T101664A47ECA515E9C0AED1348962A152BF717C8A1F3163D72B90F6283F77BD0A9B9304` |
| TELFHASH | `t1a972b97149bc35b6a69ac911f3b3b0f895331cb166f478b01027e885efd1d805ca687b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:SDE6vhtEMNexIhFjKQUzgaSX55Q/MfDVJnpg+nKu5S1k80TKmL819/OOMcbKKhKH:SDLEMA3zgPjyoLkbAXf1E0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_5a566d27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a566d27f8244dc2defc15fe0d8a6eedd712242c71b18fe6e9d028e59ecc37be"
    family = "unknown"
    file_name = "agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-05 06:41:04"
  condition:
    hash.sha256(0, filesize) == "5a566d27f8244dc2defc15fe0d8a6eedd712242c71b18fe6e9d028e59ecc37be"
}
```

### Sample 24: `e10b780130976a53`

| Field | Value |
|---|---|
| SHA-256 | `e10b780130976a531a95671cbad2136eb7ab5fe9adfddcac4b74952dd077bc0d` |
| Family label | `unknown` |
| File name | `package_utilityV1.99.7z` |
| File type | `7z` |
| First seen | `2026-12-05 06:40:37` |
| Reporter | `user35335` |
| Tags | `7z, exe, file-pumped` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e53dc1bd7beec5189f9883813f0f1f1d` |
| SHA-1 | `32457f9e8953aad98f222c8b14ef5551e63336c6` |
| SHA-256 | `e10b780130976a531a95671cbad2136eb7ab5fe9adfddcac4b74952dd077bc0d` |
| SHA3-384 | `116bc14277421dee14d59688f3d5d635b144126d2e0cbb4b09da6866b7bdf34b55adb9554d5977350db7e80adeccaf72` |
| TLSH | `T1F7A733ECF5126F5CD23AD4FE6999D231689205BFAE578B03F099F147CB81A4AF805087` |
| SSDEEP | `786432:JmdeKsmUIEYzsWwqwT+fC/XtPRr69nnV30lLla8FebYSg4quAouBRK+fY775O:IjUIEYQWwqg+fIcRVila6ygWko+4VO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `7z`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_e10b7801
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e10b780130976a531a95671cbad2136eb7ab5fe9adfddcac4b74952dd077bc0d"
    family = "unknown"
    file_name = "package_utilityV1.99.7z"
    file_type = "7z"
    first_seen = "2026-12-05 06:40:37"
  condition:
    hash.sha256(0, filesize) == "e10b780130976a531a95671cbad2136eb7ab5fe9adfddcac4b74952dd077bc0d"
}
```

### Sample 25: `dad84ec6bfdf8dae`

| Field | Value |
|---|---|
| SHA-256 | `dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762` |
| Family label | `unknown` |
| File name | `dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762.bin` |
| File type | `zip` |
| First seen | `2026-12-05 06:26:54` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, detect-debug-environment, long-sleeps, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3490b37ddaeb1b23a7d190e0843791d` |
| SHA-1 | `e83c17a23a67d3161fab3ad237d474adc74938b3` |
| SHA-256 | `dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762` |
| SHA3-384 | `785af8ce3627f8c1f67a586a4697212c5f8a9f8300ac7b57b6cb417ddb4eb13d199ebf9efabc4b1ae0425009d5bab398` |
| TLSH | `T1935533D7813C28C49F3E0A6667BF851C62188DFC204308B76B5A49A7663F39F877495B` |
| SSDEEP | `24576:+oZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRDX0nv9AbdE:+oZ9bq+MmMEL+hcjXHC/wnwdgKbC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_dad84ec6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762"
    family = "unknown"
    file_name = "dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762.bin"
    file_type = "zip"
    first_seen = "2026-12-05 06:26:54"
  condition:
    hash.sha256(0, filesize) == "dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762"
}
```

### Sample 26: `1b9832cd23ffa8fe`

| Field | Value |
|---|---|
| SHA-256 | `1b9832cd23ffa8fe73ddd7f8959c6eebea04ed6579deb96091490494c3c222c7` |
| Family label | `unknown` |
| File name | `x86_64os` |
| File type | `elf` |
| First seen | `2026-12-05 06:19:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ef1782069cd33871553232d10f6aeea7` |
| SHA-1 | `ff737654b857643b26c19ffb4537d6add726f8b6` |
| SHA-256 | `1b9832cd23ffa8fe73ddd7f8959c6eebea04ed6579deb96091490494c3c222c7` |
| SHA3-384 | `885175f49b09b0c72ce5413f98aba7ae66374e6289cd1d8a334f55167249259279c61a3e245436d736a93e21d4cf8941` |
| TLSH | `T17E342A1332B5A194DDD9C03872AA43B9CB98E0E713BAF74DDB975D90BE188807E1D352` |
| TELFHASH | `t1ff51390ab7647b5636e41b0356c9787f0ccb20e6686b18ee63f58b4724b9f873661433` |
| SSDEEP | `6144:65UKrFTWBy353yjDauDLas6uAzYC54eb:MPrlXihLa7uAcc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_1b9832cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b9832cd23ffa8fe73ddd7f8959c6eebea04ed6579deb96091490494c3c222c7"
    family = "unknown"
    file_name = "x86_64os"
    file_type = "elf"
    first_seen = "2026-12-05 06:19:05"
  condition:
    hash.sha256(0, filesize) == "1b9832cd23ffa8fe73ddd7f8959c6eebea04ed6579deb96091490494c3c222c7"
}
```

### Sample 27: `c6067745030f2a15`

| Field | Value |
|---|---|
| SHA-256 | `c6067745030f2a15a72153f0676eee143e4f314ef96e62d8df9db2f93c806fc7` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 06:19:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95347bb41537abb509d95853641e76fe` |
| SHA-1 | `ce55c425e55767b37b5949a4f2b5b233d058a8eb` |
| SHA-256 | `c6067745030f2a15a72153f0676eee143e4f314ef96e62d8df9db2f93c806fc7` |
| SHA3-384 | `004d969a545e196ff74b799797007e119c4ccc0336a79d4ffdc39cb148e8fd47a61bd18861cbd9d6611373c950b0747e` |
| TLSH | `T111556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS/:SDjxB4m5n8XlaPWi+d+a4TjxQP4R` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_027_c6067745
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6067745030f2a15a72153f0676eee143e4f314ef96e62d8df9db2f93c806fc7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:19:03"
  condition:
    hash.sha256(0, filesize) == "c6067745030f2a15a72153f0676eee143e4f314ef96e62d8df9db2f93c806fc7"
}
```

### Sample 28: `5762bc6a4549d6e8`

| Field | Value |
|---|---|
| SHA-256 | `5762bc6a4549d6e823d196d168aed5d16387ef601f63242a8adc3fb850d4f511` |
| Family label | `unknown` |
| File name | `1.6.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:59:52` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `acdcd01e29a8868069c3a23f52de8d81` |
| SHA-1 | `0bd2ebf1d281ee9d27b90aac3a0e907133b990c8` |
| SHA-256 | `5762bc6a4549d6e823d196d168aed5d16387ef601f63242a8adc3fb850d4f511` |
| SHA3-384 | `d982345818df9a45945ad4f0899a0193761587c7712f5d5a94ab37d1c8741a75e9730cbf4f21c221ccf45406a98c5deb` |
| TLSH | `T14CA4231FE550EC0105CB34B6F010D5B4B9D3EEB0BB11264BC398766B3A99FD62C96636` |
| SSDEEP | `12288:C5jnVu3rKOJR2oY5eZ+focI55pOClCIpkZrG2:C5jnVM+OJR2q+m55pTJkV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_5762bc6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5762bc6a4549d6e823d196d168aed5d16387ef601f63242a8adc3fb850d4f511"
    family = "unknown"
    file_name = "1.6.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:52"
  condition:
    hash.sha256(0, filesize) == "5762bc6a4549d6e823d196d168aed5d16387ef601f63242a8adc3fb850d4f511"
}
```

### Sample 29: `e60a183260200361`

| Field | Value |
|---|---|
| SHA-256 | `e60a1832602003610a1fbdd8d39af8ac00230dd7f432d4bf20b18705022ec8bc` |
| Family label | `unknown` |
| File name | `parasbagda-github-io-2.3.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:59:40` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1706852456a98c6ce8ba69bc7d561726` |
| SHA-1 | `7cc912327a91d1edf114443586230316121ebf25` |
| SHA-256 | `e60a1832602003610a1fbdd8d39af8ac00230dd7f432d4bf20b18705022ec8bc` |
| SHA3-384 | `147dad9721a378215c73b6548149214a1bf7da02678cffca3112e6ee62cc890bca1644a00c3166c09d9011dce3b5b953` |
| TLSH | `T163553387C17C18C84F3E06D7AFAF995C72288EFC100204766A6658AB253E75F87395DE` |
| SSDEEP | `24576:aMZyoZjxbq9j8XJlqrGAuImQIMESQ+hcqMXHC0Clwi6/CttWaRG:aMZyoZ9bq+MmMEL+hcjXHC/wnwdG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_e60a1832
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e60a1832602003610a1fbdd8d39af8ac00230dd7f432d4bf20b18705022ec8bc"
    family = "unknown"
    file_name = "parasbagda-github-io-2.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:40"
  condition:
    hash.sha256(0, filesize) == "e60a1832602003610a1fbdd8d39af8ac00230dd7f432d4bf20b18705022ec8bc"
}
```

### Sample 30: `8e85631f3e9ebbb5`

| Field | Value |
|---|---|
| SHA-256 | `8e85631f3e9ebbb5c6d9088f419d1bc713433d4b3d6b6c2dcae3f2170af6bef2` |
| Family label | `unknown` |
| File name | `github-io-pepitopere-polyodontal.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:59:26` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40d9d6c369e57575a910dbf3e1196e22` |
| SHA-1 | `55d6e9c706043691eb4a38dbbd6373b12383ffce` |
| SHA-256 | `8e85631f3e9ebbb5c6d9088f419d1bc713433d4b3d6b6c2dcae3f2170af6bef2` |
| SHA3-384 | `aa15fc4dfbe2b45aed9a4579664ae9a4d430c8a2acbd065df5a081e97b4f4887286b16813903f328b07534340ab6b3c2` |
| TLSH | `T19FC42367226F72500DFE92ED4E4156146D3D8E322A00A6FE55D8C9CE8719F0ECE35E8D` |
| SSDEEP | `12288:yeCEht59qO3g/ALyYG0ZaDajTCXMO8xzDOeQakT:VtnA/f0Za6TCXKBxlU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_8e85631f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e85631f3e9ebbb5c6d9088f419d1bc713433d4b3d6b6c2dcae3f2170af6bef2"
    family = "unknown"
    file_name = "github-io-pepitopere-polyodontal.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:26"
  condition:
    hash.sha256(0, filesize) == "8e85631f3e9ebbb5c6d9088f419d1bc713433d4b3d6b6c2dcae3f2170af6bef2"
}
```

### Sample 31: `bed7af2fc2e984a1`

| Field | Value |
|---|---|
| SHA-256 | `bed7af2fc2e984a13159a8b200f542af6041dfc2088a7d8d0c273955f8f82389` |
| Family label | `unknown` |
| File name | `github_pepitopere_io_2.3.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:59:14` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f909b30b5d052667dc5cfaf62618686` |
| SHA-1 | `eeb8f3faf217eb73ef6895b02c02d915fed64d82` |
| SHA-256 | `bed7af2fc2e984a13159a8b200f542af6041dfc2088a7d8d0c273955f8f82389` |
| SHA3-384 | `a784fb9871e12c800cbaa1c10e5c6062a7769dfe1fbfc9f7747e27b739d4e9d4e39cd2fbfa1c7d25448c8c0b5308c939` |
| TLSH | `T113B423A3FFF9785920C2B952C1615A4B641C79A4C40D9F987E480F4644F972EEB3A38F` |
| SSDEEP | `12288:WIUDzTyUi+Lb8FnNy3iO6TroDiiOeEP+6pFgSq6o2e:1GzTyaXCNySHvfiOeEW6pCce` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_bed7af2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bed7af2fc2e984a13159a8b200f542af6041dfc2088a7d8d0c273955f8f82389"
    family = "unknown"
    file_name = "github_pepitopere_io_2.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:14"
  condition:
    hash.sha256(0, filesize) == "bed7af2fc2e984a13159a8b200f542af6041dfc2088a7d8d0c273955f8f82389"
}
```

### Sample 32: `e8eb3c23a6d458eb`

| Field | Value |
|---|---|
| SHA-256 | `e8eb3c23a6d458eb1634b2fbd242d2d46cfe699b3d69e039f8532508ae2a5315` |
| Family label | `unknown` |
| File name | `App-1.1.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:59:02` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `432475e207851eee92fcb03cea41f4e2` |
| SHA-1 | `2a715384fec75d5c799eea10885d1ac845845cf1` |
| SHA-256 | `e8eb3c23a6d458eb1634b2fbd242d2d46cfe699b3d69e039f8532508ae2a5315` |
| SHA3-384 | `ccc58be2898ce7fc8f801f4d960916891692247a235c7e3b59ebdfaf6aa1e64678539497f80194728dd69000318759a1` |
| TLSH | `T1D3A4235288F447925484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:KMa5A57KiSCDe0U+m1V6ECbniSPfS3e2R3feeintFckA:KMP/De0wUTiSWzeeiA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_e8eb3c23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8eb3c23a6d458eb1634b2fbd242d2d46cfe699b3d69e039f8532508ae2a5315"
    family = "unknown"
    file_name = "App-1.1.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:02"
  condition:
    hash.sha256(0, filesize) == "e8eb3c23a6d458eb1634b2fbd242d2d46cfe699b3d69e039f8532508ae2a5315"
}
```

### Sample 33: `c3effb8a7449d49a`

| Field | Value |
|---|---|
| SHA-256 | `c3effb8a7449d49a17c5b605045c565398495de5a2a6fd140edfc55c31a915b9` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 05:53:46` |
| Reporter | `pelagosintel` |
| Tags | `China, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4dc9b2ce6680694b8abae93665598bec` |
| SHA-1 | `6c1d230ba02ac31539802aaf088bcfb4db6cdd96` |
| SHA-256 | `c3effb8a7449d49a17c5b605045c565398495de5a2a6fd140edfc55c31a915b9` |
| SHA3-384 | `b0048fe5befaf26a51b9f0f7bd04a197d0184e15ec383ee75f0ddfa3e384e4d4731490cb1f9deaf0b3a9fea75ff7ca4a` |
| TLSH | `T154E23E43AB4C8965C26D42301AF71BC6A615F6B09EE16B875750C7217FE13883C72E8F` |
| SSDEEP | `96:x94ZZh5vvU37VZqDDt0TOTLZ0BbFw2oHKk6XrMclSibFqAMcl:z4ZZXvv+VZMt0TO2bV4/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_c3effb8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3effb8a7449d49a17c5b605045c565398495de5a2a6fd140edfc55c31a915b9"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 05:53:46"
  condition:
    hash.sha256(0, filesize) == "c3effb8a7449d49a17c5b605045c565398495de5a2a6fd140edfc55c31a915b9"
}
```

### Sample 34: `e9be8530a5a9ee65`

| Field | Value |
|---|---|
| SHA-256 | `e9be8530a5a9ee658b0d18b8edba6b5b9fd4ae12c75d8f37b2cc16f0a8e41dc7` |
| Family label | `unknown` |
| File name | `linux_arm` |
| File type | `elf` |
| First seen | `2026-12-05 05:53:34` |
| Reporter | `pelagosintel` |
| Tags | `elf, Hong Kong, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8122f296a987ecad878a3cf66c681c06` |
| SHA-1 | `48ad4b2172af05da0d4629bdcd7c17e6ed310588` |
| SHA-256 | `e9be8530a5a9ee658b0d18b8edba6b5b9fd4ae12c75d8f37b2cc16f0a8e41dc7` |
| SHA3-384 | `cc3f60bdd35a346e18d1df38f9b1af07b6253e609c82acf38907e3a47f3e6a712d38e074275baab1e8b3dc6f10147bf5` |
| TLSH | `T1A4E12382BDD6CE3BCCA9627A1673C6203372C951AB439B17210C48753D83AAC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsiLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvHg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_e9be8530
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9be8530a5a9ee658b0d18b8edba6b5b9fd4ae12c75d8f37b2cc16f0a8e41dc7"
    family = "unknown"
    file_name = "linux_arm"
    file_type = "elf"
    first_seen = "2026-12-05 05:53:34"
  condition:
    hash.sha256(0, filesize) == "e9be8530a5a9ee658b0d18b8edba6b5b9fd4ae12c75d8f37b2cc16f0a8e41dc7"
}
```

### Sample 35: `e3e0cf2608e4fe5e`

| Field | Value |
|---|---|
| SHA-256 | `e3e0cf2608e4fe5e513e2fa13f6cd9a1ccf229e637eee016ffa5bb02b283830e` |
| Family label | `unknown` |
| File name | `mariogta.exe` |
| File type | `exe` |
| First seen | `2026-12-05 05:52:29` |
| Reporter | `iamaachum` |
| Tags | `dropped-by-OffLoader, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `60f2f2b3e93b0268f0abe21811562473` |
| SHA-1 | `b15338e3cd71671fd3944b2e7338ed91a05a9219` |
| SHA-256 | `e3e0cf2608e4fe5e513e2fa13f6cd9a1ccf229e637eee016ffa5bb02b283830e` |
| SHA3-384 | `0e64ee1419982f5186aa75d96e2e0d63760d9dce9a9b82a6b671f2a1d96218cb42691512e6b8d85d07ff0a7cafdfa00e` |
| IMPHASH | `0e48b926c15aa338bea988fee7197f73` |
| TLSH | `T1B5150153F69249EDC027C57886220132F6627C474B609EFB07990B1A5E3BAE1DF3DB25` |
| SSDEEP | `24576:0wTnDv5w7fr8Gvkn99G+SYGr5c/aviVsbRxmdP:0wDDxULvknTGOGvvi4X` |
| ICON-DHASH | `fef3b3f3f3b3737f` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_e3e0cf26
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3e0cf2608e4fe5e513e2fa13f6cd9a1ccf229e637eee016ffa5bb02b283830e"
    family = "unknown"
    file_name = "mariogta.exe"
    file_type = "exe"
    first_seen = "2026-12-05 05:52:29"
  condition:
    hash.sha256(0, filesize) == "e3e0cf2608e4fe5e513e2fa13f6cd9a1ccf229e637eee016ffa5bb02b283830e"
}
```

### Sample 36: `fbad07a9792ae32c`

| Field | Value |
|---|---|
| SHA-256 | `fbad07a9792ae32c3544fd7c8f57d1afaaad88c847a1d6fa098cbb1f6651a5cb` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 05:52:21` |
| Reporter | `pelagosintel` |
| Tags | `Hong Kong, macho, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51583a7b75c80205d528bc28e169b3ac` |
| SHA-1 | `c4a7c1a0311d382a79d7c6cf5717c7e1bb2d225f` |
| SHA-256 | `fbad07a9792ae32c3544fd7c8f57d1afaaad88c847a1d6fa098cbb1f6651a5cb` |
| SHA3-384 | `9c964381de9dd46ab68c09a56d81be18ef21351e8f1d792237e11328e0383f54e3f58acc3940b9de4940c29e4a31e2d3` |
| TLSH | `T1C9E23D43AF4C8965C26D42301AF70BC6A615F5B09EE16B875750C7217EE13883C72E8F` |
| SSDEEP | `96:x94ZZh5vvUN3VZqDDt0TOTLZ0BbFw2fHKk6XrMclSibFqAMcl:z4ZZXvvEVZMt0TO2bV//6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_fbad07a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbad07a9792ae32c3544fd7c8f57d1afaaad88c847a1d6fa098cbb1f6651a5cb"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 05:52:21"
  condition:
    hash.sha256(0, filesize) == "fbad07a9792ae32c3544fd7c8f57d1afaaad88c847a1d6fa098cbb1f6651a5cb"
}
```

### Sample 37: `e8f634e0ab30ab7f`

| Field | Value |
|---|---|
| SHA-256 | `e8f634e0ab30ab7fc413a3de81287f0ec82ad4291f8754e13b9ba94b975a4758` |
| Family label | `unknown` |
| File name | `linux_arm64` |
| File type | `elf` |
| First seen | `2026-12-05 05:52:09` |
| Reporter | `pelagosintel` |
| Tags | `elf, Hong Kong, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d9ddeeedd60b49e655aa513a2f0108e` |
| SHA-1 | `8d0c78883448fa05715fb362ede3f34859b822ad` |
| SHA-256 | `e8f634e0ab30ab7fc413a3de81287f0ec82ad4291f8754e13b9ba94b975a4758` |
| SHA3-384 | `44dda2f1a839b0ff4189208bf60d02a3f56ce3bfc44fd8ad51a1f4f784b52f6348664b6a31ef61cfdb57e760ca6b892f` |
| TLSH | `T15B220D27F3D4DDFFC8AA5335899307713223C83ADB828383691C56593F9B29D1E65A84` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:M7obxnzM5qu7ZVqMOCx+sAz9lmWIy/q1f7q1aiBINQ2yMBxTlnbuXI:M0xi7ZeU+sAz9sg+fagQ23jTl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_e8f634e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8f634e0ab30ab7fc413a3de81287f0ec82ad4291f8754e13b9ba94b975a4758"
    family = "unknown"
    file_name = "linux_arm64"
    file_type = "elf"
    first_seen = "2026-12-05 05:52:09"
  condition:
    hash.sha256(0, filesize) == "e8f634e0ab30ab7fc413a3de81287f0ec82ad4291f8754e13b9ba94b975a4758"
}
```

### Sample 38: `5bcc0f223ddd0e08`

| Field | Value |
|---|---|
| SHA-256 | `5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe` |
| Family label | `unknown` |
| File name | `3.6-alpha.4.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:51:57` |
| Reporter | `pelagosintel` |
| Tags | `github, SmartLoader, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4418d6a9b65c9057e050d1753508ccf` |
| SHA-1 | `eba81f86b2b86a4fb142d8ba0ca2bd1c94e1ce78` |
| SHA-256 | `5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe` |
| SHA3-384 | `6aca69ce1319e1a45eee7215d8fe8edc343b49dffa2ac69f1676a784d6c2594ed3c226cc7b5d37a4733f8e181713937a` |
| TLSH | `T139A423C279722E1ED092DE79489066CFD0AD0239796637E5538249DEE9E0031BF8FE17` |
| SSDEEP | `12288:VMGxUv4SnAQPKTYNk/wm+iTcchv4xtHYc2OnZ1:KGxUv4t1cNk/wjibhv4b2Onf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_5bcc0f22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe"
    family = "unknown"
    file_name = "3.6-alpha.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:51:57"
  condition:
    hash.sha256(0, filesize) == "5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe"
}
```

### Sample 39: `8ce826e331b22eb0`

| Field | Value |
|---|---|
| SHA-256 | `8ce826e331b22eb099f375a3fbdd1ed1df32bf13ce108e0580b4949c033071e3` |
| Family label | `GhostPulse` |
| File name | `Faceit.exe` |
| File type | `exe` |
| First seen | `2026-12-05 05:51:34` |
| Reporter | `pelagosintel` |
| Tags | `exe, GhostPulse, github, pe, US` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c44f2d03bcaf6669118860f1588854b9` |
| SHA-1 | `7ef1fa7a53e47d399d676e1d84c6cdffc3c8da6a` |
| SHA-256 | `8ce826e331b22eb099f375a3fbdd1ed1df32bf13ce108e0580b4949c033071e3` |
| SHA3-384 | `0c96ca2de05107f35e49f706dd5ef2b4fc42f2150256e15c327f00e3bbf3ce4d47b2262cdac1a29292f7ffb854414309` |
| IMPHASH | `b5a014d7eeb4c2042897567e1288a095` |
| TLSH | `T16DF6338B779191F0D4359E37CF9CE79097B4D9AA6E468E43C2548FB22F822F0454B2D8` |
| SSDEEP | `393216:+ph/sPhFh0x3t1zJLrWNPRGee+AMrGbBqA:ehV3t3fioWI` |
| ICON-DHASH | `c292ecd8f2f6fe1c` |

#### Technical Assessment

- The sample is tracked as `GhostPulse` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_GhostPulse_039_8ce826e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ce826e331b22eb099f375a3fbdd1ed1df32bf13ce108e0580b4949c033071e3"
    family = "GhostPulse"
    file_name = "Faceit.exe"
    file_type = "exe"
    first_seen = "2026-12-05 05:51:34"
  condition:
    hash.sha256(0, filesize) == "8ce826e331b22eb099f375a3fbdd1ed1df32bf13ce108e0580b4949c033071e3"
}
```

### Sample 40: `9608e82d1982470e`

| Field | Value |
|---|---|
| SHA-256 | `9608e82d1982470eec5e39d5b804f93b2316e367540fa4e2145de8c5e26bc97f` |
| Family label | `unknown` |
| File name | `ophiuroidean.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:51:13` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f33c6ef243a508d257711399f9386f62` |
| SHA-1 | `04c625bccf6d2f1d54a67f1268c124cecc69ce50` |
| SHA-256 | `9608e82d1982470eec5e39d5b804f93b2316e367540fa4e2145de8c5e26bc97f` |
| SHA3-384 | `0068cf4f3a60d772efc13023cc123e5c036cf385b8a84ad4958ef2d3607ecdbf25e6163eb06a3631a72233cb63c5d882` |
| TLSH | `T162A4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:6Ma5A57K0SCDe0U+m1V6ECbniSPfS3e2R3feeintFckO:6MPxDe0wUTiSWzeeiO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_9608e82d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9608e82d1982470eec5e39d5b804f93b2316e367540fa4e2145de8c5e26bc97f"
    family = "unknown"
    file_name = "ophiuroidean.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:51:13"
  condition:
    hash.sha256(0, filesize) == "9608e82d1982470eec5e39d5b804f93b2316e367540fa4e2145de8c5e26bc97f"
}
```

### Sample 41: `61828aff7dd80c4e`

| Field | Value |
|---|---|
| SHA-256 | `61828aff7dd80c4e4d11d0248b185584f343ace7b60727865394c2533abef668` |
| Family label | `unknown` |
| File name | `v2.8.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:50:57` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4546d60580bde907cf07d4dc604908ac` |
| SHA-1 | `e1d699775a5d3f8ea9e5362faefc997448a8a187` |
| SHA-256 | `61828aff7dd80c4e4d11d0248b185584f343ace7b60727865394c2533abef668` |
| SHA3-384 | `ed13f8fc563c156b228da4d9264ba972e734a08f50dffb35e8d2788baf161ff3b6099a11bd3f1646a59a214905265ed1` |
| TLSH | `T1E2A4231FE550EC0105CB34B6F010D5B4B9D3EEB0BB11264AC398766B3A99FD62C96636` |
| SSDEEP | `12288:y5jnVu3rKOJR2oY5eZ+focI55pOClCIpkZ7Gu:y5jnVM+OJR2q+m55pTJkp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_61828aff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61828aff7dd80c4e4d11d0248b185584f343ace7b60727865394c2533abef668"
    family = "unknown"
    file_name = "v2.8.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:50:57"
  condition:
    hash.sha256(0, filesize) == "61828aff7dd80c4e4d11d0248b185584f343ace7b60727865394c2533abef668"
}
```

### Sample 42: `0be1a6fdef7787ae`

| Field | Value |
|---|---|
| SHA-256 | `0be1a6fdef7787aea1ad35cb90b4f74c33fa278915025081e996a87aed39d0c6` |
| Family label | `unknown` |
| File name | `Release-3.7-beta.3.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:50:39` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `985e34bb900d4ee145385662a61c17aa` |
| SHA-1 | `d1aa4ec5170c5b1ba5db0db33b0a529b45870c05` |
| SHA-256 | `0be1a6fdef7787aea1ad35cb90b4f74c33fa278915025081e996a87aed39d0c6` |
| SHA3-384 | `12badc653706d33500e14818a07301f54bae8f6c7bbd5f395704b5a35e237f963e93d4f4d0405db0bf19e3926466f91b` |
| TLSH | `T172A4235288F447925484F3E6157929ED4F201CBE8E3E5B4F844FCAF40F64E8CD6EA156` |
| SSDEEP | `12288:KMa5A57KkSCDe0U+m1V6ECbniSPfS3e2R3feeintFcku:KMPBDe0wUTiSWzeeiu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_0be1a6fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0be1a6fdef7787aea1ad35cb90b4f74c33fa278915025081e996a87aed39d0c6"
    family = "unknown"
    file_name = "Release-3.7-beta.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:50:39"
  condition:
    hash.sha256(0, filesize) == "0be1a6fdef7787aea1ad35cb90b4f74c33fa278915025081e996a87aed39d0c6"
}
```

### Sample 43: `182795ba182a5f95`

| Field | Value |
|---|---|
| SHA-256 | `182795ba182a5f958b36ea3dbee123dcc3058780719d2c1bd7b5218445f30980` |
| Family label | `unknown` |
| File name | `3.0-beta.4.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:50:02` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09df1d13321bd9a39c2752fab3b11633` |
| SHA-1 | `f60975cba525dd3c7964005f40de5ec27382187f` |
| SHA-256 | `182795ba182a5f958b36ea3dbee123dcc3058780719d2c1bd7b5218445f30980` |
| SHA3-384 | `92f9eaccc750ecde396f73ef0525dc1cc86b947ec9333b276ba43f673f9c709f4361e1a5643cdca243397d7c3f28ad36` |
| TLSH | `T153A4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:SMa5A57KQSCDe0U+m1V6ECbniSPfS3e2R3feeintFck+:SMPxDe0wUTiSWzeei+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_182795ba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "182795ba182a5f958b36ea3dbee123dcc3058780719d2c1bd7b5218445f30980"
    family = "unknown"
    file_name = "3.0-beta.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:50:02"
  condition:
    hash.sha256(0, filesize) == "182795ba182a5f958b36ea3dbee123dcc3058780719d2c1bd7b5218445f30980"
}
```

### Sample 44: `3b24eb9ec16e876e`

| Field | Value |
|---|---|
| SHA-256 | `3b24eb9ec16e876eaeddd44ea5410a9d0c4f64b5891c06e0843801aab13bc538` |
| Family label | `unknown` |
| File name | `Application-1.8-beta.5.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:49:50` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e838fb2ef493823f2c4fb5d1bc569a9` |
| SHA-1 | `85635e389a526c7d4dded05f4af59faad9fa70ce` |
| SHA-256 | `3b24eb9ec16e876eaeddd44ea5410a9d0c4f64b5891c06e0843801aab13bc538` |
| SHA3-384 | `cbb6356d9c838ae10d4c7c746eeff825fd140b5ea6945c47172494da5dbe420bae95d8560b7e5e70e44fea0924b96e60` |
| TLSH | `T154A4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:IMa5A57KFSCDe0U+m1V6ECbniSPfS3e2R3feeintFckV:IMPoDe0wUTiSWzeeiV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_3b24eb9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b24eb9ec16e876eaeddd44ea5410a9d0c4f64b5891c06e0843801aab13bc538"
    family = "unknown"
    file_name = "Application-1.8-beta.5.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:50"
  condition:
    hash.sha256(0, filesize) == "3b24eb9ec16e876eaeddd44ea5410a9d0c4f64b5891c06e0843801aab13bc538"
}
```

### Sample 45: `c299dba7702c0c13`

| Field | Value |
|---|---|
| SHA-256 | `c299dba7702c0c135943414328205693d95a93c3598bdfb70947b602e972b26d` |
| Family label | `unknown` |
| File name | `App_v3.9.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:49:38` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3fbe0c3b337cb12743ed02a3c82c7dd6` |
| SHA-1 | `6f84e39961c112c9fbaf15b0fcd4acaa08d5b4f9` |
| SHA-256 | `c299dba7702c0c135943414328205693d95a93c3598bdfb70947b602e972b26d` |
| SHA3-384 | `4133029208f1aeb4c94a588b53db134fc9a236e08c78121b8b81e69ee9e5ad4baca55ebb749e8d1b3f414bb5a945afda` |
| TLSH | `T16FA4235288F447921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:gMa5A57KBSCDe0U+m1V6ECbniSPfS3e2R3feeintFckp:gMPgDe0wUTiSWzeeip` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_c299dba7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c299dba7702c0c135943414328205693d95a93c3598bdfb70947b602e972b26d"
    family = "unknown"
    file_name = "App_v3.9.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:38"
  condition:
    hash.sha256(0, filesize) == "c299dba7702c0c135943414328205693d95a93c3598bdfb70947b602e972b26d"
}
```

### Sample 46: `aee5f330e65017b9`

| Field | Value |
|---|---|
| SHA-256 | `aee5f330e65017b99cf507c538ca886ab6bdca3ff65cac25c494c26f480d7187` |
| Family label | `unknown` |
| File name | `v1.0.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:49:26` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92435ecdc6376a3372db678d5e5202cf` |
| SHA-1 | `7ad2d8dbe7426644e7487360f196b3036c976e92` |
| SHA-256 | `aee5f330e65017b99cf507c538ca886ab6bdca3ff65cac25c494c26f480d7187` |
| SHA3-384 | `cf1414048364efb74d11f7e3472cabde5f92ed8e770bb114d35c41dd43fe16391b6ca1db3a7fbb4893ba11ad5bc8c21c` |
| TLSH | `T165A4235288F547921484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD7EA156` |
| SSDEEP | `12288:IMa5A57KTSCDe0U+m1V6ECbniSPfS3e2R3feeintFck/:IMPiDe0wUTiSWzeei/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_aee5f330
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aee5f330e65017b99cf507c538ca886ab6bdca3ff65cac25c494c26f480d7187"
    family = "unknown"
    file_name = "v1.0.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:26"
  condition:
    hash.sha256(0, filesize) == "aee5f330e65017b99cf507c538ca886ab6bdca3ff65cac25c494c26f480d7187"
}
```

### Sample 47: `d2292733905d08a8`

| Field | Value |
|---|---|
| SHA-256 | `d2292733905d08a89cdc1b6c48fa252ddf153341323f95f1de51e1e0d6ff65ad` |
| Family label | `unknown` |
| File name | `3.7.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:49:13` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fc07120bc763a18b05723d1a317345cd` |
| SHA-1 | `23f3f2a75815a8133a90c6368c10a88fbb7618c2` |
| SHA-256 | `d2292733905d08a89cdc1b6c48fa252ddf153341323f95f1de51e1e0d6ff65ad` |
| SHA3-384 | `9e99ec6faebe4e3213467dba50e1e04ab0bc3fa979e043ddfcbf861fd6a010591d18171e3710156a56a7075c474d8afa` |
| TLSH | `T1C3A4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:IMa5A57KzSCDe0U+m1V6ECbniSPfS3e2R3feeintFckb:IMPCDe0wUTiSWzeeib` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_d2292733
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2292733905d08a89cdc1b6c48fa252ddf153341323f95f1de51e1e0d6ff65ad"
    family = "unknown"
    file_name = "3.7.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:13"
  condition:
    hash.sha256(0, filesize) == "d2292733905d08a89cdc1b6c48fa252ddf153341323f95f1de51e1e0d6ff65ad"
}
```

### Sample 48: `5af05e1ceeb15fcc`

| Field | Value |
|---|---|
| SHA-256 | `5af05e1ceeb15fcc2115887a9bcb2509b9538b16cb8c3a0b2a6799682ea7fc3b` |
| Family label | `unknown` |
| File name | `Dist_v1.9-beta.5.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:49:01` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c88d6bf09b206e30661f6da858d38c5` |
| SHA-1 | `f02b00d3fe6d483695314582444eda258696ec55` |
| SHA-256 | `5af05e1ceeb15fcc2115887a9bcb2509b9538b16cb8c3a0b2a6799682ea7fc3b` |
| SHA3-384 | `d16f08b6fb5f2e34bd4f8bfcc3a834bdf7bebe89951575949a727801f4e7c1af1e5010925b46c1ad1295a818e24ccf90` |
| TLSH | `T1D5A4235288F547921484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64F8CD6EA15A` |
| SSDEEP | `12288:sMa5A57KXSCDe0U+m1V6ECbniSPfS3e2R3feeintFckn:sMPaDe0wUTiSWzeein` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_5af05e1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5af05e1ceeb15fcc2115887a9bcb2509b9538b16cb8c3a0b2a6799682ea7fc3b"
    family = "unknown"
    file_name = "Dist_v1.9-beta.5.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:01"
  condition:
    hash.sha256(0, filesize) == "5af05e1ceeb15fcc2115887a9bcb2509b9538b16cb8c3a0b2a6799682ea7fc3b"
}
```

### Sample 49: `c4240b78c7608388`

| Field | Value |
|---|---|
| SHA-256 | `c4240b78c76083886c77f452be8993c12c5fd28222cf605ba88dc6ba056646bd` |
| Family label | `unknown` |
| File name | `Application_v3.4.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:48:47` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `50f930ca2c2f11d0caadfd869701846b` |
| SHA-1 | `b4060d83a462d00e5b23cdef114d1fea0469a089` |
| SHA-256 | `c4240b78c76083886c77f452be8993c12c5fd28222cf605ba88dc6ba056646bd` |
| SHA3-384 | `7796336ed55e24ab020bfca53c087abab7bbbffecec85fd034898f097f03f352d97418c1495bc3cbbdb35444c6628627` |
| TLSH | `T164A4235288F447925484F2E6157929ED8F201CBE8E3E5B4FC44FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:KMa5A57KESCDe0U+m1V6ECbniSPfS3e2R3feeintFckO:KMPhDe0wUTiSWzeeiO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_c4240b78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4240b78c76083886c77f452be8993c12c5fd28222cf605ba88dc6ba056646bd"
    family = "unknown"
    file_name = "Application_v3.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:47"
  condition:
    hash.sha256(0, filesize) == "c4240b78c76083886c77f452be8993c12c5fd28222cf605ba88dc6ba056646bd"
}
```

### Sample 50: `60d9059211736a6b`

| Field | Value |
|---|---|
| SHA-256 | `60d9059211736a6b9f41afd57ff16e11f52f954b444ae843cccaa591153920e2` |
| Family label | `unknown` |
| File name | `Dist-immigrator.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:48:34` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7eab3a1969b0d55dcb4930517828103e` |
| SHA-1 | `c622b748255d276123475e09af17c69cb01a4a4e` |
| SHA-256 | `60d9059211736a6b9f41afd57ff16e11f52f954b444ae843cccaa591153920e2` |
| SHA3-384 | `c7a8e149c207dcba2a4dedc6cc111941eb4658374e55071cf88116726f1da9a170ecaaba330266be9cade18f8cf07719` |
| TLSH | `T177A4235288F547921484F3E6157929ED8F201CBE8E3E6B4F844FCAF40F64E8CD6EA156` |
| SSDEEP | `12288:IMa5A57KXSCDe0U+m1V6ECbniSPfS3e2R3feeintFckb:IMPmDe0wUTiSWzeeib` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_60d90592
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60d9059211736a6b9f41afd57ff16e11f52f954b444ae843cccaa591153920e2"
    family = "unknown"
    file_name = "Dist-immigrator.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:34"
  condition:
    hash.sha256(0, filesize) == "60d9059211736a6b9f41afd57ff16e11f52f954b444ae843cccaa591153920e2"
}
```

### Sample 51: `a2fba165c148e7e0`

| Field | Value |
|---|---|
| SHA-256 | `a2fba165c148e7e0474a2bbc8fbb21b471245207f40092db5ea18544441820f8` |
| Family label | `unknown` |
| File name | `v1.3.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:48:20` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `754622ac61c2d4c1a79d772299ebe99d` |
| SHA-1 | `dd1451258b84b807d84fc903456f4a8e4702f07d` |
| SHA-256 | `a2fba165c148e7e0474a2bbc8fbb21b471245207f40092db5ea18544441820f8` |
| SHA3-384 | `aabc41b31eefc1ef6e85e92b69224e167f8a547742cfbec232b7faea7b1768fb890ed1b3c0fdcd716f02fbc91b1f6b1c` |
| TLSH | `T13CA4231FE550EC0105CB34B6F010D5B4B9D3EEB0BB11264AC398766B3A99FD62C96636` |
| SSDEEP | `12288:M5jnVu3rKOJR2oY5eZ+focI55pOClCIpkZjGs:M5jnVM+OJR2q+m55pTJk3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_a2fba165
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2fba165c148e7e0474a2bbc8fbb21b471245207f40092db5ea18544441820f8"
    family = "unknown"
    file_name = "v1.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:20"
  condition:
    hash.sha256(0, filesize) == "a2fba165c148e7e0474a2bbc8fbb21b471245207f40092db5ea18544441820f8"
}
```

### Sample 52: `36ee57343c61427e`

| Field | Value |
|---|---|
| SHA-256 | `36ee57343c61427e0b4e447535afbb5f8fc6830a321f2b4831e0a17e470d7936` |
| Family label | `unknown` |
| File name | `v1.6.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:48:02` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e081708b1d3e3acef3df706fd839a32` |
| SHA-1 | `a9b487b7126ebae4bd9106eb0bab9b6a06ecb538` |
| SHA-256 | `36ee57343c61427e0b4e447535afbb5f8fc6830a321f2b4831e0a17e470d7936` |
| SHA3-384 | `a7b7fea859ad85810a381a3d30dce3a2026ced63d8d1aa60ec8d6d477e4366cc5e4532bc01a916c8f959cb95e1d7040b` |
| TLSH | `T1A5A4235288F547921484F3E6157929ED4F201CBE8E3E6B4F844FCAF40F64E8CD6EA156` |
| SSDEEP | `12288:WMa5A57KKSCDe0U+m1V6ECbniSPfS3e2R3feeintFckM:WMPvDe0wUTiSWzeeiM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_36ee5734
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36ee57343c61427e0b4e447535afbb5f8fc6830a321f2b4831e0a17e470d7936"
    family = "unknown"
    file_name = "v1.6.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:02"
  condition:
    hash.sha256(0, filesize) == "36ee57343c61427e0b4e447535afbb5f8fc6830a321f2b4831e0a17e470d7936"
}
```

### Sample 53: `8d831a99d508f52b`

| Field | Value |
|---|---|
| SHA-256 | `8d831a99d508f52bd0929a480cccb28656c8511eb2bc53788ec4cc82d81439b9` |
| Family label | `unknown` |
| File name | `App-pronouncedly.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:47:49` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1fce9e4c25bfdb23028f3d36521a78db` |
| SHA-1 | `0c1d46958a9a84c536ebda7b287e5baa3a57745c` |
| SHA-256 | `8d831a99d508f52bd0929a480cccb28656c8511eb2bc53788ec4cc82d81439b9` |
| SHA3-384 | `aca3b531acad3faf720fca6bc1a7dd54602a8a3525085f73bc132b13053b73fff0f1242cd78f416a478a1b9e25c082c1` |
| TLSH | `T1CDA4235288F447925484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64F8CD6EA15A` |
| SSDEEP | `12288:6Ma5A57K6SCDe0U+m1V6ECbniSPfS3e2R3feeintFck4:6MP3De0wUTiSWzeei4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_8d831a99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d831a99d508f52bd0929a480cccb28656c8511eb2bc53788ec4cc82d81439b9"
    family = "unknown"
    file_name = "App-pronouncedly.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:47:49"
  condition:
    hash.sha256(0, filesize) == "8d831a99d508f52bd0929a480cccb28656c8511eb2bc53788ec4cc82d81439b9"
}
```

### Sample 54: `38ac8111801ce35c`

| Field | Value |
|---|---|
| SHA-256 | `38ac8111801ce35cf6e15a0d39c29c2d3c65138d99b9ccd0d4242baeb731b4ed` |
| Family label | `unknown` |
| File name | `3.8.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:47:36` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88db558b5d63a8807b83c6111e117d2c` |
| SHA-1 | `53a7d89bbdd8dd25e91179d23fdb163f80033c78` |
| SHA-256 | `38ac8111801ce35cf6e15a0d39c29c2d3c65138d99b9ccd0d4242baeb731b4ed` |
| SHA3-384 | `b7dc135deb85996a6fa78bfce429b0dff3000b64fcf9eed3983ba79becee1661e8ccd76eaafc7fa5ff3447e209cfbba6` |
| TLSH | `T1B3A4235288F447925484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:qMa5A57KySCDe0U+m1V6ECbniSPfS3e2R3feeintFckQ:qMPPDe0wUTiSWzeeiQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_38ac8111
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38ac8111801ce35cf6e15a0d39c29c2d3c65138d99b9ccd0d4242baeb731b4ed"
    family = "unknown"
    file_name = "3.8.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:47:36"
  condition:
    hash.sha256(0, filesize) == "38ac8111801ce35cf6e15a0d39c29c2d3c65138d99b9ccd0d4242baeb731b4ed"
}
```

### Sample 55: `bfb184f19638f8df`

| Field | Value |
|---|---|
| SHA-256 | `bfb184f19638f8df735e4270683e0022433bfe9299b3a6f0e811c7bf17db01a4` |
| Family label | `unknown` |
| File name | `v2.5.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:47:11` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4d4361354ffb5d7425aacfd398af432` |
| SHA-1 | `f5e0dd0673d570044c56b251f3b309399d93faa9` |
| SHA-256 | `bfb184f19638f8df735e4270683e0022433bfe9299b3a6f0e811c7bf17db01a4` |
| SHA3-384 | `ebbc08a28ed89281a34b71b3e579c4ee88f00b039136d425251ee9c065da45d98b185c2bbdfd14ea06685264f7a23340` |
| TLSH | `T133A4235288F447925484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA156` |
| SSDEEP | `12288:UMa5A57KbSCDe0U+m1V6ECbniSPfS3e2R3feeintFck/:UMP+De0wUTiSWzeei/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_bfb184f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bfb184f19638f8df735e4270683e0022433bfe9299b3a6f0e811c7bf17db01a4"
    family = "unknown"
    file_name = "v2.5.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:47:11"
  condition:
    hash.sha256(0, filesize) == "bfb184f19638f8df735e4270683e0022433bfe9299b3a6f0e811c7bf17db01a4"
}
```

### Sample 56: `d9495f8b228fecb1`

| Field | Value |
|---|---|
| SHA-256 | `d9495f8b228fecb10687f13417bcb345cdf7cff20a6e90651f80ddfde1d2b27e` |
| Family label | `unknown` |
| File name | `Application_v2.4.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:46:57` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c4f1222f17028fea0181765789f4984` |
| SHA-1 | `feff185cec8287c04a4a8921f9ac322f7f2098a9` |
| SHA-256 | `d9495f8b228fecb10687f13417bcb345cdf7cff20a6e90651f80ddfde1d2b27e` |
| SHA3-384 | `e207395718bb6667fd6f9d23a4be4000c5d85bed0629ff05b4940d9cee64d0b437e820ce1320a27adb081db86782ea43` |
| TLSH | `T190A4235288F547921484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD7EA15A` |
| SSDEEP | `12288:qMa5A57KeSCDe0U+m1V6ECbniSPfS3e2R3feeintFckQ:qMPPDe0wUTiSWzeeiQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_d9495f8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9495f8b228fecb10687f13417bcb345cdf7cff20a6e90651f80ddfde1d2b27e"
    family = "unknown"
    file_name = "Application_v2.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:46:57"
  condition:
    hash.sha256(0, filesize) == "d9495f8b228fecb10687f13417bcb345cdf7cff20a6e90651f80ddfde1d2b27e"
}
```

### Sample 57: `7bfa9d035651b6c0`

| Field | Value |
|---|---|
| SHA-256 | `7bfa9d035651b6c05a6ddd6e41d4db9823e36831e477eb2af199125c041bf0a1` |
| Family label | `unknown` |
| File name | `v3.4.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:46:43` |
| Reporter | `pelagosintel` |
| Tags | `github, US, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d5522eed62d323a0846f16f40ced05a` |
| SHA-1 | `86517e55a24d7076d74c8356ebf71f48e6619e41` |
| SHA-256 | `7bfa9d035651b6c05a6ddd6e41d4db9823e36831e477eb2af199125c041bf0a1` |
| SHA3-384 | `9cac838417e2ab6f8d19c1b971efdea8ac4e67d13a2562c37c91ed5c99b47d5ba403ffe0735acfa75e3bea7280b0aee6` |
| TLSH | `T1B9A4235288F547921484F2E6157929ED4F201CBE8E3E5B4F844FCAF40F64F8CD6EA15A` |
| SSDEEP | `12288:0Ma5A57KNSCDe0U+m1V6ECbniSPfS3e2R3feeintFckd:0MPwDe0wUTiSWzeeid` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_7bfa9d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7bfa9d035651b6c05a6ddd6e41d4db9823e36831e477eb2af199125c041bf0a1"
    family = "unknown"
    file_name = "v3.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:46:43"
  condition:
    hash.sha256(0, filesize) == "7bfa9d035651b6c05a6ddd6e41d4db9823e36831e477eb2af199125c041bf0a1"
}
```

### Sample 58: `19f2fa50cf8d7b45`

| Field | Value |
|---|---|
| SHA-256 | `19f2fa50cf8d7b450a0687a6d3efb8baf31650634af48b00c922ac43f1ae0cc8` |
| Family label | `unknown` |
| File name | `v1.7.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:46:20` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9208b897362876b36fdff914b760620d` |
| SHA-1 | `6017107529275c8489a82d030e4cbc848bc9c6a2` |
| SHA-256 | `19f2fa50cf8d7b450a0687a6d3efb8baf31650634af48b00c922ac43f1ae0cc8` |
| SHA3-384 | `2d7d32c2fa237c9e12eb3ddf7ce62b2fbe6b6c18ce20ca0d36fead23edf7753ccc7df5dcc62f7feae77d26a2954256e1` |
| TLSH | `T17DA4235288F447925484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:0Ma5A57KTSCDe0U+m1V6ECbniSPfS3e2R3feeintFckn:0MPWDe0wUTiSWzeein` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_19f2fa50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19f2fa50cf8d7b450a0687a6d3efb8baf31650634af48b00c922ac43f1ae0cc8"
    family = "unknown"
    file_name = "v1.7.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:46:20"
  condition:
    hash.sha256(0, filesize) == "19f2fa50cf8d7b450a0687a6d3efb8baf31650634af48b00c922ac43f1ae0cc8"
}
```

### Sample 59: `ba531e7ba8582083`

| Field | Value |
|---|---|
| SHA-256 | `ba531e7ba85820835bc0c6fc0202130227819e3156b3c201ba9204acac53e064` |
| Family label | `unknown` |
| File name | `Latest-ironworks.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:45:59` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b36093f5165bc3648bdd0a13083a8d1c` |
| SHA-1 | `8c8650a59f1d7bf8b9ffeb1a334e91ecb2d82318` |
| SHA-256 | `ba531e7ba85820835bc0c6fc0202130227819e3156b3c201ba9204acac53e064` |
| SHA3-384 | `8dd20f3936b37cb99b1f0e1486c3bc85c6c88ef566fa45e86e27023e0a6b78b821d7e817d060af18553ff8d2692a0cdd` |
| TLSH | `T151A4235288F447925484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:yMa5A57KuSCDe0U+m1V6ECbniSPfS3e2R3feeintFcks:yMPLDe0wUTiSWzeeis` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_ba531e7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba531e7ba85820835bc0c6fc0202130227819e3156b3c201ba9204acac53e064"
    family = "unknown"
    file_name = "Latest-ironworks.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:59"
  condition:
    hash.sha256(0, filesize) == "ba531e7ba85820835bc0c6fc0202130227819e3156b3c201ba9204acac53e064"
}
```

### Sample 60: `914f9585f9cd6ad4`

| Field | Value |
|---|---|
| SHA-256 | `914f9585f9cd6ad43d599d670fb819269c299dfdc9f4d53fb310c72a175dde5b` |
| Family label | `unknown` |
| File name | `Latest-3.6.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:45:47` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0dc33f97ca53ec1a894e33f12fd3444` |
| SHA-1 | `4c8f2898576c9d8d842e9e96ffa67c0ff478407e` |
| SHA-256 | `914f9585f9cd6ad43d599d670fb819269c299dfdc9f4d53fb310c72a175dde5b` |
| SHA3-384 | `acc9a4e1a04c728769a82406f83bcfca28c0e3b50ea0eeed347ff21ab04d8becd2757afc5ea85779ad53e19849d33bbc` |
| TLSH | `T11AA4235288F447921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:4Ma5A57KbSCDe0U+m1V6ECbniSPfS3e2R3feeintFckT:4MPqDe0wUTiSWzeeiT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_914f9585
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "914f9585f9cd6ad43d599d670fb819269c299dfdc9f4d53fb310c72a175dde5b"
    family = "unknown"
    file_name = "Latest-3.6.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:47"
  condition:
    hash.sha256(0, filesize) == "914f9585f9cd6ad43d599d670fb819269c299dfdc9f4d53fb310c72a175dde5b"
}
```

### Sample 61: `c3dbd7fdee8ecb05`

| Field | Value |
|---|---|
| SHA-256 | `c3dbd7fdee8ecb05ded2e6178b3e506d58d551719cc6ba8734537b32376c2706` |
| Family label | `unknown` |
| File name | `1.3.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:45:34` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec8ee9fe4a0def207c9794827797bcc1` |
| SHA-1 | `13b80e7d345ed41a52c01a046bb8e3cea9e51677` |
| SHA-256 | `c3dbd7fdee8ecb05ded2e6178b3e506d58d551719cc6ba8734537b32376c2706` |
| SHA3-384 | `ad7425dd04c12fda2f8628c6b8a09f2bb41f64e5cfb9b8b7490932bcfa86fc5f2661313acf07bee23491f8ba79b7dc3e` |
| TLSH | `T132A4235288F547921484F3E6157929ED8F201CBE8E3E6B4F844FCAF40F64E8CD6EA156` |
| SSDEEP | `12288:oMa5A57KHSCDe0U+m1V6ECbniSPfS3e2R3feeintFckr:oMPWDe0wUTiSWzeeir` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_c3dbd7fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3dbd7fdee8ecb05ded2e6178b3e506d58d551719cc6ba8734537b32376c2706"
    family = "unknown"
    file_name = "1.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:34"
  condition:
    hash.sha256(0, filesize) == "c3dbd7fdee8ecb05ded2e6178b3e506d58d551719cc6ba8734537b32376c2706"
}
```

### Sample 62: `1694b4e9df333783`

| Field | Value |
|---|---|
| SHA-256 | `1694b4e9df333783bad419320de88c1003d7b58aab91ba299d1151ffebbf309e` |
| Family label | `unknown` |
| File name | `Dist_2.0.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:45:23` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7cb08b71610191943fb020fb21114762` |
| SHA-1 | `fff6ea0c2633d97768cb26ecd83fb49dbb07d73f` |
| SHA-256 | `1694b4e9df333783bad419320de88c1003d7b58aab91ba299d1151ffebbf309e` |
| SHA3-384 | `932c3b369b894341c41b0a8fe781b0f3ae272e68bb6b0ff9c3a7c8e279f0e5287e40ee0de1514f150fc5cf801fa4b0f8` |
| TLSH | `T1D0A4235288F587921484F3E6157929ED4F201CBE8E3E6B4F844FCAF40F64E8CD6EA156` |
| SSDEEP | `12288:mMa5A57KuSCDe0U+m1V6ECbniSPfS3e2R3feeintFck0:mMPfDe0wUTiSWzeei0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_1694b4e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1694b4e9df333783bad419320de88c1003d7b58aab91ba299d1151ffebbf309e"
    family = "unknown"
    file_name = "Dist_2.0.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:23"
  condition:
    hash.sha256(0, filesize) == "1694b4e9df333783bad419320de88c1003d7b58aab91ba299d1151ffebbf309e"
}
```

### Sample 63: `50db805f682c5899`

| Field | Value |
|---|---|
| SHA-256 | `50db805f682c5899b501f748d109e533a717cefdf95c07c13c3ac8576e66d327` |
| Family label | `unknown` |
| File name | `v3.7.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:45:00` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4cec2d6ded3ceded9625988f1b59d3e1` |
| SHA-1 | `e5fa761d8f8e762231bbc8be8015ea89542a7ac0` |
| SHA-256 | `50db805f682c5899b501f748d109e533a717cefdf95c07c13c3ac8576e66d327` |
| SHA3-384 | `e4190d253a6f511d1acc14f151e9733bdaa289ed55081f1e90be316f820ffb4df43482936a85d25380f48e7f92aa4560` |
| TLSH | `T1D8A4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:IMa5A57KzSCDe0U+m1V6ECbniSPfS3e2R3feeintFckb:IMPCDe0wUTiSWzeeib` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_50db805f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "50db805f682c5899b501f748d109e533a717cefdf95c07c13c3ac8576e66d327"
    family = "unknown"
    file_name = "v3.7.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:00"
  condition:
    hash.sha256(0, filesize) == "50db805f682c5899b501f748d109e533a717cefdf95c07c13c3ac8576e66d327"
}
```

### Sample 64: `53788845760a846d`

| Field | Value |
|---|---|
| SHA-256 | `53788845760a846dda14aac511d0dbac59b1216f5ad8c07909d19af550bec702` |
| Family label | `unknown` |
| File name | `Release_Ravindranath.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:44:43` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `241770b76a51a6fda683202485ae643a` |
| SHA-1 | `39bd54e379cb57f6605c53c6c9d0eae67331bb3f` |
| SHA-256 | `53788845760a846dda14aac511d0dbac59b1216f5ad8c07909d19af550bec702` |
| SHA3-384 | `6853c6d2fd15d851d4679af8ba46f9c651a96520c376ad6425c8476b73737fffe8a38fdecb01158df26c924ce42a2dee` |
| TLSH | `T1E6A4235288F547921484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64F8CD6EA15A` |
| SSDEEP | `12288:UMa5A57KDSCDe0U+m1V6ECbniSPfS3e2R3feeintFckb:UMPGDe0wUTiSWzeeib` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_53788845
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53788845760a846dda14aac511d0dbac59b1216f5ad8c07909d19af550bec702"
    family = "unknown"
    file_name = "Release_Ravindranath.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:44:43"
  condition:
    hash.sha256(0, filesize) == "53788845760a846dda14aac511d0dbac59b1216f5ad8c07909d19af550bec702"
}
```

### Sample 65: `7a1cec348d2b2462`

| Field | Value |
|---|---|
| SHA-256 | `7a1cec348d2b24620d7ffc898d11104330d2c7342a9e3f32851f0e0410475890` |
| Family label | `unknown` |
| File name | `v2.1.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:44:31` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b9dff8c821e052e8705e4735ca9c183` |
| SHA-1 | `af192ce6d40ea5e0a8f7cfdd5692ad324cd6066e` |
| SHA-256 | `7a1cec348d2b24620d7ffc898d11104330d2c7342a9e3f32851f0e0410475890` |
| SHA3-384 | `040c5b49759f033806f5b3dafb8b108a371cbec12dbb145a6b934cd8f9afa9500ac05a915dbb3f5bd4224c50b4c272ec` |
| TLSH | `T150A4235288F547921484F2E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD7EA15A` |
| SSDEEP | `12288:qMa5A57K0SCDe0U+m1V6ECbniSPfS3e2R3feeintFckC:qMPVDe0wUTiSWzeeiC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_7a1cec34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7a1cec348d2b24620d7ffc898d11104330d2c7342a9e3f32851f0e0410475890"
    family = "unknown"
    file_name = "v2.1.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:44:31"
  condition:
    hash.sha256(0, filesize) == "7a1cec348d2b24620d7ffc898d11104330d2c7342a9e3f32851f0e0410475890"
}
```

### Sample 66: `39e84c98d40ed00e`

| Field | Value |
|---|---|
| SHA-256 | `39e84c98d40ed00e0e0125b42cb4f31f1fe5b8f7aa0aea1e18653d6adb05d39a` |
| Family label | `unknown` |
| File name | `1.1.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:44:19` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b5d9e8ff01e428d4c6b42faed479a65` |
| SHA-1 | `20c9cad3373847abce9c906d818e0550a86d1066` |
| SHA-256 | `39e84c98d40ed00e0e0125b42cb4f31f1fe5b8f7aa0aea1e18653d6adb05d39a` |
| SHA3-384 | `f40e63297854a2612ae3900aea8dd68cab138afee92ec59175408a0f8a4694fdfd501baeb3f8214f51ad971b08ce8fef` |
| TLSH | `T1F9A4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:cMa5A57K5SCDe0U+m1V6ECbniSPfS3e2R3feeintFckh:cMPcDe0wUTiSWzeeih` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_39e84c98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39e84c98d40ed00e0e0125b42cb4f31f1fe5b8f7aa0aea1e18653d6adb05d39a"
    family = "unknown"
    file_name = "1.1.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:44:19"
  condition:
    hash.sha256(0, filesize) == "39e84c98d40ed00e0e0125b42cb4f31f1fe5b8f7aa0aea1e18653d6adb05d39a"
}
```

### Sample 67: `476c9191c69d0761`

| Field | Value |
|---|---|
| SHA-256 | `476c9191c69d07611828d5a3089a861141b37c34dd39e8da46a4e67e2c506b3a` |
| Family label | `unknown` |
| File name | `Dist-2.2.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:43:58` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d04252ccfd7f888d30a0fa0c9a0a2f29` |
| SHA-1 | `936185ed21339d3a50f71687e12cddbb11eb52a6` |
| SHA-256 | `476c9191c69d07611828d5a3089a861141b37c34dd39e8da46a4e67e2c506b3a` |
| SHA3-384 | `1af56a949e73a134d7a730b9a9d1fd93b269245f42b623e06acfb77b1c30fef41eba89a83d2c04077d61d8def9b3662b` |
| TLSH | `T1FEA4235288F547921484F3E6157929ED8F201CBE8E3E5B4F844FCAF40F64E8CD6EA15A` |
| SSDEEP | `12288:QMa5A57K1SCDe0U+m1V6ECbniSPfS3e2R3feeintFck9:QMPUDe0wUTiSWzeei9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_476c9191
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "476c9191c69d07611828d5a3089a861141b37c34dd39e8da46a4e67e2c506b3a"
    family = "unknown"
    file_name = "Dist-2.2.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:43:58"
  condition:
    hash.sha256(0, filesize) == "476c9191c69d07611828d5a3089a861141b37c34dd39e8da46a4e67e2c506b3a"
}
```

### Sample 68: `844e87f1578191b7`

| Field | Value |
|---|---|
| SHA-256 | `844e87f1578191b713e36bd99476ee3bbb90bec8a076ab547ed40961dc768e93` |
| Family label | `unknown` |
| File name | `io_parasbagda_github_1.9.zip` |
| File type | `zip` |
| First seen | `2026-12-05 05:43:46` |
| Reporter | `pelagosintel` |
| Tags | `github, zip, zipexec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6929615569980511db7b2937fd46762b` |
| SHA-1 | `254be3e694de9f659cdc53a0e17f7cb6cb085357` |
| SHA-256 | `844e87f1578191b713e36bd99476ee3bbb90bec8a076ab547ed40961dc768e93` |
| SHA3-384 | `7f4f3cb1efe35d1bdb48d684a407c22db86b4e12b56e2fddb00f85bcccb34b19443fed1daa01dd2bb107064d3bcab1cb` |
| TLSH | `T1FBB42369227F71900C7543A84B468124FC3E5EB2AE00DD93EDDCAA4D8F5BB195638E0E` |
| SSDEEP | `12288:07JZAaFpefqO3g/ALyYG0ZaDajTCXMO8xzDOe3W0:gLpezA/f0Za6TCXKBxm0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_844e87f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "844e87f1578191b713e36bd99476ee3bbb90bec8a076ab547ed40961dc768e93"
    family = "unknown"
    file_name = "io_parasbagda_github_1.9.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:43:46"
  condition:
    hash.sha256(0, filesize) == "844e87f1578191b713e36bd99476ee3bbb90bec8a076ab547ed40961dc768e93"
}
```

### Sample 69: `a07b91215d6e870e`

| Field | Value |
|---|---|
| SHA-256 | `a07b91215d6e870e9f9fc1e36946ef898573f161da335cdb741be8bc9f90b830` |
| Family label | `HijackLoader` |
| File name | `hijackloaderpayload.tar` |
| File type | `tar` |
| First seen | `2026-12-05 05:42:14` |
| Reporter | `atEricParker` |
| Tags | `hijackloader, hvnc, rat, tar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1371cfed95bd384d9f071b8aadd55ece` |
| SHA-1 | `6118acd7f6d1b8a12e06f59df9b6574ab53f7b86` |
| SHA-256 | `a07b91215d6e870e9f9fc1e36946ef898573f161da335cdb741be8bc9f90b830` |
| SHA3-384 | `5d241bed4b830a02865527ba70f5f9fa78722012877b9f146a62c1030098f33fb44b82cca58defd9a21dbd07b8780959` |
| TLSH | `T18747D02139D24071E9E3163559F9FB7521ACF9608B399CCB269807DD0E705C26B3BBA3` |
| SSDEEP | `393216:vfPDbWnXGHGhmiEO1xrJ3Y0qfPDbWnXGHGhmiEO1xrJ3Y0:3PDbWnWm9rEPDbWnWm9r` |

#### Technical Assessment

- The sample is tracked as `HijackLoader` by MalwareBazaar metadata.
- The observed artifact type is `tar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_HijackLoader_069_a07b9121
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a07b91215d6e870e9f9fc1e36946ef898573f161da335cdb741be8bc9f90b830"
    family = "HijackLoader"
    file_name = "hijackloaderpayload.tar"
    file_type = "tar"
    first_seen = "2026-12-05 05:42:14"
  condition:
    hash.sha256(0, filesize) == "a07b91215d6e870e9f9fc1e36946ef898573f161da335cdb741be8bc9f90b830"
}
```

### Sample 70: `da8f5fbc8f9acc7e`

| Field | Value |
|---|---|
| SHA-256 | `da8f5fbc8f9acc7e5b1c827187b091b9b0cc377c4d16e39a4e434ae5c8c6a804` |
| Family label | `unknown` |
| File name | `darwin_arm64` |
| File type | `macho` |
| First seen | `2026-12-05 05:38:28` |
| Reporter | `pelagosintel` |
| Tags | `Hong Kong, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bad4bc536099d6f28a2b8a7678dfcb31` |
| SHA-1 | `3f73fe08d57bc3e1fc9f221b1eb803f39115a46f` |
| SHA-256 | `da8f5fbc8f9acc7e5b1c827187b091b9b0cc377c4d16e39a4e434ae5c8c6a804` |
| SHA3-384 | `1557e7153c31f84db61962f7f4ae2c9bdbd6ca66e53f47372aa33a80513e2080863b65b4c50e06bff3589804c03f63f2` |
| TLSH | `T17BF273239B1C5922C48C623C42BF6742A23BF1A145D677774B00872DAFCA3C5B9E5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7mHY4z1dgngS6BndngN/4B0:RUdp8j3jvpWK7KYMdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_da8f5fbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da8f5fbc8f9acc7e5b1c827187b091b9b0cc377c4d16e39a4e434ae5c8c6a804"
    family = "unknown"
    file_name = "darwin_arm64"
    file_type = "macho"
    first_seen = "2026-12-05 05:38:28"
  condition:
    hash.sha256(0, filesize) == "da8f5fbc8f9acc7e5b1c827187b091b9b0cc377c4d16e39a4e434ae5c8c6a804"
}
```

### Sample 71: `f668e446d2559657`

| Field | Value |
|---|---|
| SHA-256 | `f668e446d2559657cdbcdf09cd491a0b379a8b17354c87a411b5960841318e76` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 05:38:17` |
| Reporter | `pelagosintel` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd8775a6c9aaf0d488fa16d81705e58d` |
| SHA-1 | `7a7cbeaa35c9e40d5cf06777a10758c70bb2de51` |
| SHA-256 | `f668e446d2559657cdbcdf09cd491a0b379a8b17354c87a411b5960841318e76` |
| SHA3-384 | `98905f7e886c6b29e239289c8a7f2cd618459ca61bcb16ed77823b137ff167f816a4d505df04c39d3c3b676df25a7a52` |
| TLSH | `T1CAE22D43AB4C8965C26D52301AF71BC6A616F5B09EE16B875750C7217EE13883C72E8F` |
| SSDEEP | `96:x94ZZh5vvUIVZqDDt0TOTLZ0BbFw2KHKk6XrMclSibFqAMcl:z4ZZXvvNVZMt0TO2bVW/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_f668e446
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f668e446d2559657cdbcdf09cd491a0b379a8b17354c87a411b5960841318e76"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 05:38:17"
  condition:
    hash.sha256(0, filesize) == "f668e446d2559657cdbcdf09cd491a0b379a8b17354c87a411b5960841318e76"
}
```

### Sample 72: `b5a475808f9b8162`

| Field | Value |
|---|---|
| SHA-256 | `b5a475808f9b81627dab8a4df16ea4261db199e679ce7608567320cd641739b5` |
| Family label | `HijackLoader` |
| File name | `dll.msi` |
| File type | `msi` |
| First seen | `2026-12-05 05:37:22` |
| Reporter | `atEricParker` |
| Tags | `clickfix, hijackloader, msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `03c2a976e0b7baf374a016f70a46ac9c` |
| SHA-1 | `38c4dbf23315bb58e086743adaf140b1713bdb4e` |
| SHA-256 | `b5a475808f9b81627dab8a4df16ea4261db199e679ce7608567320cd641739b5` |
| SHA3-384 | `50f2e0193bb7bc90780a2c4f21dfdaa445a23184f8d8412a5f19a57c76a1b8d22e17da497e138e9e668b4ebf9fe6c5ad` |
| TLSH | `T12C3833DDEE273262D7AE583E44A967E8E1146E418229883597EB7F0C3C703D2DA1F14D` |
| SSDEEP | `3145728:CqOKxYn25aBXGERajjnosOCjyTTBZxbRF:CCxC2cTRajr/OrFF` |

#### Technical Assessment

- The sample is tracked as `HijackLoader` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_HijackLoader_072_b5a47580
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5a475808f9b81627dab8a4df16ea4261db199e679ce7608567320cd641739b5"
    family = "HijackLoader"
    file_name = "dll.msi"
    file_type = "msi"
    first_seen = "2026-12-05 05:37:22"
  condition:
    hash.sha256(0, filesize) == "b5a475808f9b81627dab8a4df16ea4261db199e679ce7608567320cd641739b5"
}
```

### Sample 73: `6c1ac805d19f7460`

| Field | Value |
|---|---|
| SHA-256 | `6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790` |
| Family label | `unknown` |
| File name | `6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790.bin` |
| File type | `zip` |
| First seen | `2026-12-05 05:26:07` |
| Reporter | `amirulcyber` |
| Tags | `smartloader, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bdeb273af4255f4c45018509e67a8775` |
| SHA-1 | `2c895bdb8fc4e8367219138dd3938b7825a6ab28` |
| SHA-256 | `6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790` |
| SHA3-384 | `250b683a192fecb70376bbe49e3343c2e6bc764faff5ea8bee7a0f08f9526ab1671116048abab4fdd116b0de2f5eedc3` |
| TLSH | `T15BB423F193429E0B23A4DAB457A3DB3371CE7292769D9311CA06CA9F4C7072896DC16F` |
| SSDEEP | `12288:Lkmht7DrvdyiLCCH1oHF9nJ/qjuy4goJrrzTPwkZ:LkmHzMkH1ELnK4goJnn1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_6c1ac805
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790"
    family = "unknown"
    file_name = "6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790.bin"
    file_type = "zip"
    first_seen = "2026-12-05 05:26:07"
  condition:
    hash.sha256(0, filesize) == "6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790"
}
```

### Sample 74: `0b523f0d1fd1800e`

| Field | Value |
|---|---|
| SHA-256 | `0b523f0d1fd1800e3a04013d9aabe3d306109f355c6e29e9c6f7232ce863e554` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-05 04:51:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3648b6868cd4ec23ff39b1d8fdedc9ec` |
| SHA-1 | `6c456f62e5547b10c29c6da9f030c1ab689c52dd` |
| SHA-256 | `0b523f0d1fd1800e3a04013d9aabe3d306109f355c6e29e9c6f7232ce863e554` |
| SHA3-384 | `15d3695a911a6ebeb8cbe5455e5e9452008f4929ea4076600c60819ee1361e5565008dc8819faa9bad1c7221d64ab1a1` |
| TLSH | `T1A2556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS7:SDjxB4m5n8XlaPWi+d+a4TjxQP4t` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_0b523f0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b523f0d1fd1800e3a04013d9aabe3d306109f355c6e29e9c6f7232ce863e554"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 04:51:04"
  condition:
    hash.sha256(0, filesize) == "0b523f0d1fd1800e3a04013d9aabe3d306109f355c6e29e9c6f7232ce863e554"
}
```

### Sample 75: `c4d46a8c10236706`

| Field | Value |
|---|---|
| SHA-256 | `c4d46a8c10236706664af6835d7406caae04a5bb7946470a19eb28ac3cf89f95` |
| Family label | `VShell` |
| File name | `c4d46a8c10236706.bin` |
| File type | `exe` |
| First seen | `2026-12-05 04:24:32` |
| Reporter | `Tuxxin` |
| Tags | `exe, rozena, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b06b21be26f8c70709c100039ededd7` |
| SHA-1 | `b2633712fb4c43cacd22a28ccae7b27bb5d63ff3` |
| SHA-256 | `c4d46a8c10236706664af6835d7406caae04a5bb7946470a19eb28ac3cf89f95` |
| SHA3-384 | `c0c0dec42d2df6239daba8c3634ab50c916f3f60a1a34d6e4cde8e9b0ced87eabac7126f0ec624901868499098c132a8` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1AD716188F3135EF1E43C46F900D3A514C169ABB8C250BF4D5E60381D3C210BA255AF96` |
| SSDEEP | `48:6Icwm0ct2WHJ8zrD7TLjpSpc1ZsSYr8XxhxhwcRaK:4jRttSNSYp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_075_c4d46a8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d46a8c10236706664af6835d7406caae04a5bb7946470a19eb28ac3cf89f95"
    family = "VShell"
    file_name = "c4d46a8c10236706.bin"
    file_type = "exe"
    first_seen = "2026-12-05 04:24:32"
  condition:
    hash.sha256(0, filesize) == "c4d46a8c10236706664af6835d7406caae04a5bb7946470a19eb28ac3cf89f95"
}
```

### Sample 76: `0823c90082fd72b0`

| Field | Value |
|---|---|
| SHA-256 | `0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1` |
| Family label | `Mirai` |
| File name | `0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1` |
| File type | `elf` |
| First seen | `2026-12-05 04:17:46` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e65589cce36d4e1574bd654b6beb219` |
| SHA-1 | `a0d1792e8d7fade12e3145a42e63c7e01b8f53f9` |
| SHA-256 | `0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1` |
| SHA3-384 | `0a0987dc318d941dd698fa52e9309341ee6b4a9493208ed0481c1bbaedeebd8bbde11dce43eb0594dd9149c305007fb2` |
| TLSH | `T15131FF1A2F901F37DDA6CC37518A275139CC842FB16A63956234E964BD3FA05E3D38A8` |
| SSDEEP | `24:uY23H/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLCS:kff2MpnuDW3l6df9HOScTLmPkOTlFj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_0823c900
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1"
    family = "Mirai"
    file_name = "0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1"
    file_type = "elf"
    first_seen = "2026-12-05 04:17:46"
  condition:
    hash.sha256(0, filesize) == "0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1"
}
```

### Sample 77: `9d6c9d9406d99052`

| Field | Value |
|---|---|
| SHA-256 | `9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d` |
| Family label | `Mirai` |
| File name | `9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d` |
| File type | `elf` |
| First seen | `2026-12-05 03:51:47` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00a31d48efb3a153f6a1c37988a64717` |
| SHA-1 | `b6ecc13f6dd41031bd0cc6320b833194b61c7356` |
| SHA-256 | `9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d` |
| SHA3-384 | `0774eac1e307f12271488a79eab99538f1554b0d6bd568b5a90aa831e241cd5b6b8ec4fe1f230b90cb6ae8314d9160bb` |
| TLSH | `T1D6632BC5A667E8F2C80302B820F7FF365C32FCB62325E697D3B4AFD269455C16046669` |
| TELFHASH | `t1c22107f62ebf0ce9f6d02840c24e2f16755de23b29a033b08613d875216fe021078c38` |
| SSDEEP | `1536:h6cTNNcjcPu/dURdYlvs59q9ChmF4Uam:AcTNNcjcPOdudYhUq9QmKUa` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_9d6c9d94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d"
    family = "Mirai"
    file_name = "9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d"
    file_type = "elf"
    first_seen = "2026-12-05 03:51:47"
  condition:
    hash.sha256(0, filesize) == "9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d"
}
```

### Sample 78: `3c7d90733207bf14`

| Field | Value |
|---|---|
| SHA-256 | `3c7d90733207bf146718cda73fbe90825f1dbbdecfdf46765c74cbc4f57a0c3c` |
| Family label | `unknown` |
| File name | `162.243.174.108` |
| File type | `sh` |
| First seen | `2026-12-05 03:51:22` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `24faf7aa7abafa5e665e9d685b3376b7` |
| SHA-1 | `aefd846df1394a2cd25a4adce6d190ac3303b287` |
| SHA-256 | `3c7d90733207bf146718cda73fbe90825f1dbbdecfdf46765c74cbc4f57a0c3c` |
| SHA3-384 | `da63aa6eb06671452d3239cacd89b80315d5fda47e48526db080b686423a439d6586a2d73300f0bb3f450113abc1034b` |
| TLSH | `T194010C9682357A71B8CACF8333604C4D960BC0921C5EB294A945CF7A2D6CE14F975F42` |
| SSDEEP | `12:e8puUL9puo4Lp+tu6LjpuqmL7GHuoLFtulLtYu+LpuumL3GtucLGjVRHJJooVLW5:e8puE9puoopYumtuL0uYFtu96uapuuiy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_3c7d9073
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c7d90733207bf146718cda73fbe90825f1dbbdecfdf46765c74cbc4f57a0c3c"
    family = "unknown"
    file_name = "162.243.174.108"
    file_type = "sh"
    first_seen = "2026-12-05 03:51:22"
  condition:
    hash.sha256(0, filesize) == "3c7d90733207bf146718cda73fbe90825f1dbbdecfdf46765c74cbc4f57a0c3c"
}
```

### Sample 79: `b70d2bf95ec978c5`

| Field | Value |
|---|---|
| SHA-256 | `b70d2bf95ec978c5c88f864919698b24d117514f25f5a80cc1c560a64ad9d57b` |
| Family label | `unknown` |
| File name | `162.243.174.108` |
| File type | `sh` |
| First seen | `2026-12-05 03:49:26` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be4c312d47010651f1eebdddee708b19` |
| SHA-1 | `8ab6159ae4cf4113b3b70f34538419f0152d4ec1` |
| SHA-256 | `b70d2bf95ec978c5c88f864919698b24d117514f25f5a80cc1c560a64ad9d57b` |
| SHA3-384 | `e2948d508d7d2a392e4929935f58486ad380ec8fd8fb20fceaf8b0a0e4baeefbe356312a04b0a4a704d61b7a7e117709` |
| TLSH | `T1BCE072E88270AFB038C7061A370C14C0E28BE022162F24C0A1D6EA3C287C908F442BB4` |
| SSDEEP | `6:eRX5CrLuXFtuvkPLdeCk9Lei9qqwWgiz8cDFSXi9qqwWgiz8cDFNIg:evC6FtuULcT7oVLWoVaj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_b70d2bf9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b70d2bf95ec978c5c88f864919698b24d117514f25f5a80cc1c560a64ad9d57b"
    family = "unknown"
    file_name = "162.243.174.108"
    file_type = "sh"
    first_seen = "2026-12-05 03:49:26"
  condition:
    hash.sha256(0, filesize) == "b70d2bf95ec978c5c88f864919698b24d117514f25f5a80cc1c560a64ad9d57b"
}
```

### Sample 80: `3fd4b7d627ce25f8`

| Field | Value |
|---|---|
| SHA-256 | `3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a` |
| Family label | `unknown` |
| File name | `3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a.exe` |
| File type | `exe` |
| First seen | `2026-12-05 03:39:39` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `14cdd5cade625907ea927f9fcd8e5e59` |
| SHA-1 | `d8c1dffe210040d9d3923d26d536617063d25b7b` |
| SHA-256 | `3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a` |
| SHA3-384 | `3ed97f3d066b9a847397781125e5b2a2c7c235bf985ec8ba97edcb1fd7a0c0842d79d7a3282ac927e355e6fbd191e7cd` |
| IMPHASH | `61259b55b8912888e90f516ca08dc514` |
| TLSH | `T11B0733F4B39B2411DADC0AF2156D9F224676B7A3B58E50172F00AF02721CEC69AD1E77` |
| SSDEEP | `393216:Q4lolSYisobuJgjRfgyGn2aMQw96PaBa7P48sPkPatwHPuSQh9yuuC:Q4ySYWqQRiIEkwP48sbtwHPu3/Xr` |
| ICON-DHASH | `f8f0f4c8c8c8d8f0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_3fd4b7d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a"
    family = "unknown"
    file_name = "3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a.exe"
    file_type = "exe"
    first_seen = "2026-12-05 03:39:39"
  condition:
    hash.sha256(0, filesize) == "3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a"
}
```

### Sample 81: `3f52b7cfe3df1cc5`

| Field | Value |
|---|---|
| SHA-256 | `3f52b7cfe3df1cc52620c0f6f171e9777c19be41917312cd6b0f9623a531e3f7` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 03:33:36` |
| Reporter | `pelagosintel` |
| Tags | `China, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f41aa0aea255c4cf118fbe2eb050a25d` |
| SHA-1 | `fa2527490723adc4675aa023bf6ae955d0cbe0a8` |
| SHA-256 | `3f52b7cfe3df1cc52620c0f6f171e9777c19be41917312cd6b0f9623a531e3f7` |
| SHA3-384 | `9acf56130750c9864c3af964898d597b3a8c80bc1af0d65a133efab9318fe45ea7040725f162efb23d6920e1a7cdd0c7` |
| TLSH | `T1B1E24F43675C5929D05D83B962FB5B576609F8A009D45B432F50DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEn5DbDP67li97WsCqwYjqclS06W1YbqclSl:GI2n5DbDygwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_3f52b7cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f52b7cfe3df1cc52620c0f6f171e9777c19be41917312cd6b0f9623a531e3f7"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:33:36"
  condition:
    hash.sha256(0, filesize) == "3f52b7cfe3df1cc52620c0f6f171e9777c19be41917312cd6b0f9623a531e3f7"
}
```

### Sample 82: `0615801c335477bb`

| Field | Value |
|---|---|
| SHA-256 | `0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac` |
| Family label | `unknown` |
| File name | `0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:34` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f575abf4717922f445ee799201ee29c5` |
| SHA-1 | `c72cf047e27a97f129d9328371550af3a58b2660` |
| SHA-256 | `0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac` |
| SHA3-384 | `c8938f7058bac257e3be3a6e990dbb8d9a176756b131f6a51c6bd2971a69271c8877bac957d885b84a6f69a3f0aede14` |
| TLSH | `T17D31DB8F1B615EF8F529E93C47335735675BD21403C08389E2ACE9405ED430D89AEAD9` |
| SSDEEP | `24:3u4dsgph8Amsyz4u37I8pa8+Ddz3N9l5zBkEp7ilAGnEMrTAfDnTLssexMqs:exgpEferD/9LuEp8nn2TqxMqs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_0615801c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac"
    family = "unknown"
    file_name = "0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:34"
  condition:
    hash.sha256(0, filesize) == "0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac"
}
```

### Sample 83: `089bfde0c0eef2d5`

| Field | Value |
|---|---|
| SHA-256 | `089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50` |
| Family label | `unknown` |
| File name | `089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:30` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e51921bbd427b42d460b07d62905a4e` |
| SHA-1 | `cb6727f8e6e0a742f69e00488ad42f4ea4b11ec1` |
| SHA-256 | `089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50` |
| SHA3-384 | `5955383053cafe3f12efde69b21547e030df88470aaf4730df04d783a8a2852656c6446c4515cdae1782cc5c4473e9bd` |
| TLSH | `T17173931AAB601EF7E8ABCC3741B89B4A14CC655722A93FB17530E424B74B54F19E3CB4` |
| SSDEEP | `768:JGSlgBA9yorznjCFYPEq7C0nqNaK2dJB/tumI7w:NlgBAMqGzUnqs9tuE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_089bfde0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50"
    family = "unknown"
    file_name = "089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:30"
  condition:
    hash.sha256(0, filesize) == "089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50"
}
```

### Sample 84: `084d846a5f6c4871`

| Field | Value |
|---|---|
| SHA-256 | `084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387` |
| Family label | `unknown` |
| File name | `084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:27` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f161fa5ced7bc8922dbf827c5b9fbfeb` |
| SHA-1 | `f3d12183b8196210dbb13fb0f70db61394df5009` |
| SHA-256 | `084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387` |
| SHA3-384 | `2e6ea4c098874e2d1150d4f5ac40fcaac7a2b0235dfedb373502958814fd679c29958cea661a37a5936d9cc352b1ed4a` |
| TLSH | `T142119795F750AC6AC1F8593A964757107335DB04A19233628B086B472C1AB3D6F13589` |
| SSDEEP | `12:BAL/4QvktdlzvOGC4aHSOA3gREJavB9ijE6wSBFCYVuLlpssar2BRyKIqFu0fx0N:uTcRKGp8A3gRGaJ9ixBBuLlC9gjSqjS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_084d846a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387"
    family = "unknown"
    file_name = "084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:27"
  condition:
    hash.sha256(0, filesize) == "084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387"
}
```

### Sample 85: `8373b2f400882210`

| Field | Value |
|---|---|
| SHA-256 | `8373b2f40088221084f1951c868b02edd018c460f0ff79f466c2732ce5dc27aa` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 03:33:27` |
| Reporter | `pelagosintel` |
| Tags | `China, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5284f088e53a915f9fcc0d59b92925b5` |
| SHA-1 | `31d02dde605c4cdffe38dea34d50e2cae5e0f335` |
| SHA-256 | `8373b2f40088221084f1951c868b02edd018c460f0ff79f466c2732ce5dc27aa` |
| SHA3-384 | `80f14160bddebff09eab874fea3cf47fba545c5c0d38c20efa72d0281333df67366295ccffc236ac42716184ac67a89e` |
| TLSH | `T197E22D43AB4C8965C26D82301AF71BC6A616F5B09EE16B875750C7217EE17883C72E8F` |
| SSDEEP | `96:x94ZZh5vvURVZqDDt0TOTLZ0BbFw24HKk6XrMclSibFqAMcl:z4ZZXvv4VZMt0TO2bVI/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_8373b2f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8373b2f40088221084f1951c868b02edd018c460f0ff79f466c2732ce5dc27aa"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:33:27"
  condition:
    hash.sha256(0, filesize) == "8373b2f40088221084f1951c868b02edd018c460f0ff79f466c2732ce5dc27aa"
}
```

### Sample 86: `04f9d74f0c755619`

| Field | Value |
|---|---|
| SHA-256 | `04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8` |
| Family label | `unknown` |
| File name | `04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:24` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8c80a3e35e9b16a3fff78e07dcffabc` |
| SHA-1 | `26771ac7609e50dd0344b386e071dd142890467c` |
| SHA-256 | `04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8` |
| SHA3-384 | `ad027cc0a160904cc9bc31436a365f3a1ed90432cd4ef4efc4ac52571baf5ce5ba37c733aca3ec7d32b99c5912cbe607` |
| TLSH | `T19731024A6F719EF8F56AD53C87378B3523AED21442C08289D1ECD9005E8030D8DEEBE9` |
| SSDEEP | `24:3u44RD8AmyT/z2HdllPDMqtWB4u37I8pa8+Ddz3N9l5zBkEp7ilAGnEMrTAfDnTD:eaQ2H7m1ErD/9LuEp8nn2TqxMqs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_04f9d74f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8"
    family = "unknown"
    file_name = "04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:24"
  condition:
    hash.sha256(0, filesize) == "04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8"
}
```

### Sample 87: `145fa24d6d783c84`

| Field | Value |
|---|---|
| SHA-256 | `145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538` |
| Family label | `unknown` |
| File name | `145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:20` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46919b4aa64fc4165655c83b11846228` |
| SHA-1 | `4716c7ee720dcaa33cd6cdf649d79dc110602787` |
| SHA-256 | `145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538` |
| SHA3-384 | `f013bf14d1286510e78b249735b8beadf990e0286d34d2a231c1c60269c9b4d992945931a599336a2ceb340b9f723079` |
| TLSH | `T14041231E6F900F37DD66CC37014B17622ACC842B716A63966334E964BD2F606A7D38E8` |
| SSDEEP | `24:B/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLCdXZkt:Vf2MpnuDW3l6df9HOScTLmPkOTlFSXZM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_145fa24d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538"
    family = "unknown"
    file_name = "145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:20"
  condition:
    hash.sha256(0, filesize) == "145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538"
}
```

### Sample 88: `2261706fb621f21b`

| Field | Value |
|---|---|
| SHA-256 | `2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756` |
| Family label | `unknown` |
| File name | `2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:17` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c40437014db1903f333daa77159ae0d` |
| SHA-1 | `c0e68752889c4dcbd0adf0e0e0ce1216820b94f8` |
| SHA-256 | `2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756` |
| SHA3-384 | `d7f7a570ddd4f5f04880d57561302462ffd0d8cb90a909e7dd8db6233985dcc514586e6c27f9d7db6ee17230b85913a3` |
| TLSH | `T17C31D3D99B669ED4F664813D8B370F3973DD568A42D04345D16CEA040F8074E84BEBE9` |
| SSDEEP | `24:3izXgmY88msvP988my+89qlsC4aEUasvzEpAHzWQTAfHTLHUB9vGHquFlkd7qU1Y:yzwm9MEt8YzE4zaLHI9clK7hCu0k5M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_2261706f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756"
    family = "unknown"
    file_name = "2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:17"
  condition:
    hash.sha256(0, filesize) == "2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756"
}
```

### Sample 89: `25f1f5e73f58238c`

| Field | Value |
|---|---|
| SHA-256 | `25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56` |
| Family label | `unknown` |
| File name | `25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:13` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01c246f220efd908efe3361b544476f1` |
| SHA-1 | `1fa75dfbbef32bcb7010fbed4bdec4b0543aecea` |
| SHA-256 | `25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56` |
| SHA3-384 | `f9c0b9fe70169aa014861efc6ed6774b51a671a8c0a42523acf107b83b6f9fd2bdf7874263d2968fcccd6528ec6227c7` |
| TLSH | `T1E621D98F4B215AF8E66AE53C4B338329370BC62003C18389E29CA6004F9570D4DFBAD8` |
| SSDEEP | `24:3u4dsgp0zBkEp7ilAGnEMrTAfDnTLssexMqs:exgp0uEp8nn2TqxMqs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_25f1f5e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56"
    family = "unknown"
    file_name = "25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:13"
  condition:
    hash.sha256(0, filesize) == "25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56"
}
```

### Sample 90: `d861e04730e23e09`

| Field | Value |
|---|---|
| SHA-256 | `d861e04730e23e09ba07053c8ed8ef347272a8e7954d9b56cec7d1b0caf3d71a` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 03:33:11` |
| Reporter | `pelagosintel` |
| Tags | `China, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8dfeb202703669029f1abbe7ba32cbf` |
| SHA-1 | `97b5e8ce92bf75991385065bbf361188fa71ac9b` |
| SHA-256 | `d861e04730e23e09ba07053c8ed8ef347272a8e7954d9b56cec7d1b0caf3d71a` |
| SHA3-384 | `8b6b7d68606915d8038dc4f55a66ed4e7c08e702ee619a23b0583d652d44c4c801264341cb97a8cc5b03cc457a84580c` |
| TLSH | `T155E25F43675C5929D04D83BA62FB1B536609F8A009D45B432F50DA282FE23C47CB0EDB` |
| SSDEEP | `96:xcIZEg5DbDP67li97WsCyRwYjqclS06W1YbqclSl:GI2g5DbDyERwYjqcll6W+qclW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_d861e047
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d861e04730e23e09ba07053c8ed8ef347272a8e7954d9b56cec7d1b0caf3d71a"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:33:11"
  condition:
    hash.sha256(0, filesize) == "d861e04730e23e09ba07053c8ed8ef347272a8e7954d9b56cec7d1b0caf3d71a"
}
```

### Sample 91: `20b65972e74d8f72`

| Field | Value |
|---|---|
| SHA-256 | `20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293` |
| Family label | `unknown` |
| File name | `20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:09` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a31bf8985fc78727c9069e8a39383f8` |
| SHA-1 | `349ca4b9b8aecc75d46cd7790a99498f65689194` |
| SHA-256 | `20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293` |
| SHA3-384 | `92135989cfda3a79d23a7d7f0df2b96091d203ae114d8096e04d3dca3e36345db41b001d89c473703cddcf7194a928e7` |
| TLSH | `T1AE11D09AB3D3BD7BCC540537E9A723206350EA94861FF25397312B2C1C2F2191F2106E` |
| SSDEEP | `24:JYolMlKGMrUlFSy4WzLCkIddx2HuGIfNfc7T7z:JYolMarkFSy4WzLmGIfNy3z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_20b65972
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293"
    family = "unknown"
    file_name = "20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:09"
  condition:
    hash.sha256(0, filesize) == "20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293"
}
```

### Sample 92: `2cbd551bf25f4d7d`

| Field | Value |
|---|---|
| SHA-256 | `2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c` |
| Family label | `unknown` |
| File name | `2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c` |
| File type | `elf` |
| First seen | `2026-12-05 03:33:05` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e74598169cdcabf10ec5e11a5b41c16` |
| SHA-1 | `b4bb43eaddf5ea1142df78b42d7f25f993ebdf31` |
| SHA-256 | `2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c` |
| SHA3-384 | `f67ce6600cf9a9450c4f10a4e265c01b0842efdb0d7627465d540449bab0ea48879377ead7168fee57e78d5952441299` |
| TLSH | `T146F02289D7D7BC2BCC6800368253477121B0C8D04316E703B7323C6D0C162091D5109E` |
| SSDEEP | `12:BrLyzX4llMQvGzCZU3Iy6d12BOilcd0N7rS0N7z:JColMvuGID1Nfc7T7z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_2cbd551b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c"
    family = "unknown"
    file_name = "2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:05"
  condition:
    hash.sha256(0, filesize) == "2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c"
}
```

### Sample 93: `573adfc01d2e6f47`

| Field | Value |
|---|---|
| SHA-256 | `573adfc01d2e6f47db44037716a2e648bc94eb20bca09980182fa3bc2992ba02` |
| Family label | `unknown` |
| File name | `darwin_arm64` |
| File type | `macho` |
| First seen | `2026-12-05 03:32:53` |
| Reporter | `pelagosintel` |
| Tags | `Hong Kong, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed235c3ffafc40464c6813b3dbf78dd6` |
| SHA-1 | `121823318cb5376a0de5f97c0ca3ac0f3603a1d1` |
| SHA-256 | `573adfc01d2e6f47db44037716a2e648bc94eb20bca09980182fa3bc2992ba02` |
| SHA3-384 | `3c781fc47e71f15352465ba169249715b6bc78e99ea63e2bfd1538f1d9efcbdd109a5e55987311b341bf51cede0a3530` |
| TLSH | `T14DF25F139B1C0A61C05D633C92BB1B426276F5D086C56B674B10C72CAFCA3C5BDB9D8B` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMRMPlxkllLRgowjWaXLRgoz0MLAau:MGL7IKo4Gxcf/mJfPlilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_573adfc0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "573adfc01d2e6f47db44037716a2e648bc94eb20bca09980182fa3bc2992ba02"
    family = "unknown"
    file_name = "darwin_arm64"
    file_type = "macho"
    first_seen = "2026-12-05 03:32:53"
  condition:
    hash.sha256(0, filesize) == "573adfc01d2e6f47db44037716a2e648bc94eb20bca09980182fa3bc2992ba02"
}
```

### Sample 94: `3435620d583a0e29`

| Field | Value |
|---|---|
| SHA-256 | `3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6` |
| Family label | `Mirai` |
| File name | `3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6` |
| File type | `elf` |
| First seen | `2026-12-05 03:32:48` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fbf679b21a364a045c257075033f43b7` |
| SHA-1 | `b7582d7e87ca85c5ebc7a2e3aa08dd2aae4d8cd0` |
| SHA-256 | `3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6` |
| SHA3-384 | `505217b9fc94afbae9d757cdd25c4aea4d0cb3a255c1c6fec4797d1c09f68c6c4b108bd42d07d08f86525d2ad6eeae98` |
| TLSH | `T1E221D04A6F803F76C973CD30084B674637D8D065B195A3A18324F920FC3DB91A6F28E4` |
| SSDEEP | `12:B/ogIl0/MRgUPk5oY2RmCwl1c3Rmm1kRm3l1+o6DpH1D9l+vlyiBf2QknDT1Yl9T:uY23H/ki9mpHRWIixZuDa9mCSXZkt` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_3435620d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6"
    family = "Mirai"
    file_name = "3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:48"
  condition:
    hash.sha256(0, filesize) == "3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6"
}
```

### Sample 95: `31651d593033ced1`

| Field | Value |
|---|---|
| SHA-256 | `31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f` |
| Family label | `Mirai` |
| File name | `31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f` |
| File type | `elf` |
| First seen | `2026-12-05 03:32:44` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af37a4bb15b6ef5889d581ac2a1dcc43` |
| SHA-1 | `ab8cf3c0c69c8eb6c82761b18bf657f0621c7230` |
| SHA-256 | `31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f` |
| SHA3-384 | `99f1a17aee7a832cec3584a6e6773413ea6b558e9243a205e6b03ef27c3b912331ca3bfe6445607c98129a87f5028706` |
| TLSH | `T1B321C49AA3D37D27CC540137DC6F5310B352AE91C65FF153E72216290C2F60A1F2115A` |
| SSDEEP | `24:JYolM+at6EoKGMrUlFSy4WzLCkIddx2HuGIfNfc7T7z:JYolMFtRrkFSy4WzLmGIfNy3z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_31651d59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f"
    family = "Mirai"
    file_name = "31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:44"
  condition:
    hash.sha256(0, filesize) == "31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f"
}
```

### Sample 96: `34bd32ed39f973fd`

| Field | Value |
|---|---|
| SHA-256 | `34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e` |
| Family label | `unknown` |
| File name | `34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e` |
| File type | `elf` |
| First seen | `2026-12-05 03:32:40` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a033bf458fa5184ddeb89b40870513e2` |
| SHA-1 | `01d034bf23fcb13e7e447742264a848f1d0f8276` |
| SHA-256 | `34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e` |
| SHA3-384 | `8ce0003af6ef06279ab4e9c7c423f9465d4982e12e625229fddbad7ad7dd744f0a0af1085712588d0f57aaf4c18ed015` |
| TLSH | `T15631111E6F900E33DA66CC36425B532226CC842B716A93972370E960BD1F946A7D3CEC` |
| SSDEEP | `24:zNmpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLCdXZkt:52MpnuDW3l6df9HOScTLmPkOTlFSXZM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_34bd32ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e"
    family = "unknown"
    file_name = "34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:40"
  condition:
    hash.sha256(0, filesize) == "34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e"
}
```

### Sample 97: `fdbb4ff67c0fcf1e`

| Field | Value |
|---|---|
| SHA-256 | `fdbb4ff67c0fcf1ef807f82f944bd7ed731c6d95d0f5764f79b5e5bfe6ed35ff` |
| Family label | `unknown` |
| File name | `darwin_amd64` |
| File type | `macho` |
| First seen | `2026-12-05 03:32:39` |
| Reporter | `pelagosintel` |
| Tags | `Hong Kong, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4f90fbfc870a9b0b1df66adb44b79779` |
| SHA-1 | `f266231f43b5087ad7e7f1648b341b3383a7b2f6` |
| SHA-256 | `fdbb4ff67c0fcf1ef807f82f944bd7ed731c6d95d0f5764f79b5e5bfe6ed35ff` |
| SHA3-384 | `149cc203d58c9335ddf72450a58fd47735feb2b8cb950bba83cb251adce82248cd30ef80e3f3d8811785956a95453ff9` |
| TLSH | `T199E22E43AB4C8965C26D52301AF71BC6A616F5B09EE16B875750C7217EE13883C72E8F` |
| SSDEEP | `96:x94ZZh5vvUIVZqDDt0TOTLZ0BbFw2tHKk6XrMclSibFqAMcl:z4ZZXvvNVZMt0TO2bVJ/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_fdbb4ff6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdbb4ff67c0fcf1ef807f82f944bd7ed731c6d95d0f5764f79b5e5bfe6ed35ff"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:32:39"
  condition:
    hash.sha256(0, filesize) == "fdbb4ff67c0fcf1ef807f82f944bd7ed731c6d95d0f5764f79b5e5bfe6ed35ff"
}
```

### Sample 98: `30a0bbfd784aef9f`

| Field | Value |
|---|---|
| SHA-256 | `30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9` |
| Family label | `Mirai` |
| File name | `30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9` |
| File type | `elf` |
| First seen | `2026-12-05 03:32:35` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78bb7e516e0ce83cbeaec2714d066f60` |
| SHA-1 | `7cf5173ee4821d23c2a58462813162d4fc1132f1` |
| SHA-256 | `30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9` |
| SHA3-384 | `4c2471cfbf0fa3af983a2242efdf5ef8e7d500fac1075d704abc6af99823468f672e7aae10c227ab16ad1bb490524fc5` |
| TLSH | `T101E20852BF418F03C58361B1FB9F43587B21BB6DDAEB3342A625BFA127436D10A1A614` |
| SSDEEP | `768:8PRwsZB+anM+4wSXquOfrPYgk42Y1fkk/Iv7aI3AtR:ZI4+uquOfbpkrYe8EaIwL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_30a0bbfd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9"
    family = "Mirai"
    file_name = "30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:35"
  condition:
    hash.sha256(0, filesize) == "30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9"
}
```

### Sample 99: `3f489c3e6cb3c03c`

| Field | Value |
|---|---|
| SHA-256 | `3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7` |
| Family label | `unknown` |
| File name | `3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7` |
| File type | `elf` |
| First seen | `2026-12-05 03:32:27` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7274e1ad786e98393adfd657833dab85` |
| SHA-1 | `101a0e96d8bf983828e2210fda15c574df3645e6` |
| SHA-256 | `3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7` |
| SHA3-384 | `94e34aaccdfba1d1e52a507127b8c8770c566f7638785bb28a54932870f32e314c6fcdcc046abf7b46283cb5bcda2906` |
| TLSH | `T1050197A5F766FC76C4F9443D838B5B00B339CA14B2D273238718AA576C1367E2E07006` |
| SSDEEP | `12:BAL/4Qvkt2E6wSBFCYVuLlpssar2BRyKIqFu0fx0CZvekCH:uTcaBBuLlC9gjSqjS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_3f489c3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7"
    family = "unknown"
    file_name = "3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:27"
  condition:
    hash.sha256(0, filesize) == "3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7"
}
```

### Sample 100: `3e03777196706d6b`

| Field | Value |
|---|---|
| SHA-256 | `3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85` |
| Family label | `unknown` |
| File name | `3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85` |
| File type | `elf` |
| First seen | `2026-12-05 03:32:17` |
| Reporter | `NDA0E` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c92c4b17e58fdb25405059a38acdf2c9` |
| SHA-1 | `d9f7688069d8720f26af553d9ba3bd0af565d098` |
| SHA-256 | `3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85` |
| SHA3-384 | `a04a1bccb3d61a592ba3a77379d183484c404ec1a9067ec35dc066d8ba246f99cf4b719497042760861694cb2ba3365b` |
| TLSH | `T146F022A6EBDB7C1BCC6402328A838B711270DC98835CF703E732182E0C2A3092E101CC` |
| SSDEEP | `12:BrLyxX4llMQvsJ/gP9qD/2BOilcd0N7rS0N7z:JYolMlgP9qD/Nfc7T7z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_3e037771
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85"
    family = "unknown"
    file_name = "3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:17"
  condition:
    hash.sha256(0, filesize) == "3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85"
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
 * Generated: 2026-12-05T08:00:55.657688+00:00
 */

rule MalwareBazaar_Mirai_001_6a12eaab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-05 07:52:04"
  condition:
    hash.sha256(0, filesize) == "6a12eaab4e269bd0c3faa4b4dbf33fd1f3d5e66fc2d5816133ac227d54321018"
}

rule MalwareBazaar_unknown_002_981ab3c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "981ab3c09faaace25f7087995560864bc544a65ef42a6e0c84a6dcfa2dcf4799"
    family = "unknown"
    file_name = "bin"
    file_type = "elf"
    first_seen = "2026-12-05 07:48:11"
  condition:
    hash.sha256(0, filesize) == "981ab3c09faaace25f7087995560864bc544a65ef42a6e0c84a6dcfa2dcf4799"
}

rule MalwareBazaar_unknown_003_99ba7049
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b"
    family = "unknown"
    file_name = "Linux64"
    file_type = "elf"
    first_seen = "2026-12-05 07:48:04"
  condition:
    hash.sha256(0, filesize) == "99ba7049ce11d496756a94b5b3754f85d68bde16d976d585667d5a25e9d6e21b"
}

rule MalwareBazaar_RemusStealer_004_f8b5d24d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8b5d24d686258a75875ac6ad906c26c5e2f6eecb0acfb90bd4f8f7790b7b647"
    family = "RemusStealer"
    file_name = "launcher.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:36:49"
  condition:
    hash.sha256(0, filesize) == "f8b5d24d686258a75875ac6ad906c26c5e2f6eecb0acfb90bd4f8f7790b7b647"
}

rule MalwareBazaar_unknown_005_8a445c2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a445c2e44d280886d97ef30892e9b348450d417243e5ce09c8f9040d98e3bd5"
    family = "unknown"
    file_name = "glaicer.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:36:11"
  condition:
    hash.sha256(0, filesize) == "8a445c2e44d280886d97ef30892e9b348450d417243e5ce09c8f9040d98e3bd5"
}

rule MalwareBazaar_unknown_006_3798ee11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3798ee1131b4294bb8e79b7377c881aa0c34d3686e66a5ce30c538061200b86b"
    family = "unknown"
    file_name = "macho_3798ee1131b4.bin"
    file_type = "macho"
    first_seen = "2026-12-05 07:29:31"
  condition:
    hash.sha256(0, filesize) == "3798ee1131b4294bb8e79b7377c881aa0c34d3686e66a5ce30c538061200b86b"
}

rule MalwareBazaar_CoinMiner_007_c61b5421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15"
    family = "CoinMiner"
    file_name = "c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15"
    file_type = "exe"
    first_seen = "2026-12-05 07:25:47"
  condition:
    hash.sha256(0, filesize) == "c61b5421cf545d98d088c3799a0c95d4ea35750a130f902ad8d87ae7a0888a15"
}

rule MalwareBazaar_unknown_008_5563e7cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5563e7cfbc5abe2d863ae7e03399dfbc0aeb82fe2a45eda526d22ddb68eb44b9"
    family = "unknown"
    file_name = "ElysiumExecutor.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:25:34"
  condition:
    hash.sha256(0, filesize) == "5563e7cfbc5abe2d863ae7e03399dfbc0aeb82fe2a45eda526d22ddb68eb44b9"
}

rule MalwareBazaar_unknown_009_e7cee6cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7cee6cf1f0a1ed466ecf7484ad6814f7051a930e6cd535e52165fdd5c7aa430"
    family = "unknown"
    file_name = "77.164.222.37"
    file_type = "sh"
    first_seen = "2026-12-05 07:21:21"
  condition:
    hash.sha256(0, filesize) == "e7cee6cf1f0a1ed466ecf7484ad6814f7051a930e6cd535e52165fdd5c7aa430"
}

rule MalwareBazaar_Prometei_010_b674b65f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b674b65f33304510578072725763ca582484f5a6b036591373a9bf3ce17f1b20"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:10:05"
  condition:
    hash.sha256(0, filesize) == "b674b65f33304510578072725763ca582484f5a6b036591373a9bf3ce17f1b20"
}

rule MalwareBazaar_Prometei_011_8d33bdc2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d33bdc2a556a787b505944bc8f4da64bc71a057dd3b27356c9ff270baf39b82"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:05:04"
  condition:
    hash.sha256(0, filesize) == "8d33bdc2a556a787b505944bc8f4da64bc71a057dd3b27356c9ff270baf39b82"
}

rule MalwareBazaar_unknown_012_28391f63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9"
    family = "unknown"
    file_name = "28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:02:37"
  condition:
    hash.sha256(0, filesize) == "28391f633dc27a6c1889c44cc4347f3c586f5f8b1c4413d6358336e4e1a035b9"
}

rule MalwareBazaar_unknown_013_d9653efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d"
    family = "unknown"
    file_name = "d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d.exe"
    file_type = "dll"
    first_seen = "2026-12-05 07:02:31"
  condition:
    hash.sha256(0, filesize) == "d9653efe310d19824800bf6fae68df08849d2cfcc8b6802875e49b09abf1d12d"
}

rule MalwareBazaar_unknown_014_05f4ba87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d"
    family = "unknown"
    file_name = "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:01:38"
  condition:
    hash.sha256(0, filesize) == "05f4ba87ed91247f230b100e4a1162ef53e08b86f40258172ab10df4999f102d"
}

rule MalwareBazaar_unknown_015_12e81f72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29"
    family = "unknown"
    file_name = "12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:01:30"
  condition:
    hash.sha256(0, filesize) == "12e81f72f9cf7fc1587d6d1c2e7f665ce7383a30fb2ecb6b799b8e3d7ffbfe29"
}

rule MalwareBazaar_Prometei_016_053229ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "053229edcf1fdc9de7a2eb2449b9ab9d0be10eec44d756e017ec97d53f2da27a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:01:04"
  condition:
    hash.sha256(0, filesize) == "053229edcf1fdc9de7a2eb2449b9ab9d0be10eec44d756e017ec97d53f2da27a"
}

rule MalwareBazaar_unknown_017_e84ae7f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c"
    family = "unknown"
    file_name = "e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c.exe"
    file_type = "exe"
    first_seen = "2026-12-05 07:00:16"
  condition:
    hash.sha256(0, filesize) == "e84ae7f2a73c9aad2346c80a7f61e159cc7ac41ebf98c65a91abefb2ed9c2c6c"
}

rule MalwareBazaar_Prometei_018_7d2b3be0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d2b3be0719880bf394b65bf706d94fb38e3629694caaefdf0778c9afabdf927"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 07:00:04"
  condition:
    hash.sha256(0, filesize) == "7d2b3be0719880bf394b65bf706d94fb38e3629694caaefdf0778c9afabdf927"
}

rule MalwareBazaar_Prometei_019_fe1909c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe1909c0b51cbf4fdcf707dc74fe9c18afaeb5ea1ba47481184c771a018118f2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:58:04"
  condition:
    hash.sha256(0, filesize) == "fe1909c0b51cbf4fdcf707dc74fe9c18afaeb5ea1ba47481184c771a018118f2"
}

rule MalwareBazaar_Prometei_020_dd5c48c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd5c48c3e294c5006a9fc8ff26346428b23510f8b1832311597ab5cf631b7a72"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:54:07"
  condition:
    hash.sha256(0, filesize) == "dd5c48c3e294c5006a9fc8ff26346428b23510f8b1832311597ab5cf631b7a72"
}

rule MalwareBazaar_Prometei_021_922e4a1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "922e4a1c947c7ab53ae7b9671d70c23480f1ced48d2ee996f50d7dfbbb397d35"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:54:04"
  condition:
    hash.sha256(0, filesize) == "922e4a1c947c7ab53ae7b9671d70c23480f1ced48d2ee996f50d7dfbbb397d35"
}

rule MalwareBazaar_unknown_022_97514567
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97514567bbc0ad4c55c78ad00252e166a5a0981221692e33b59d6d7efd84639f"
    family = "unknown"
    file_name = "package_utilityV1.99_patched.exe"
    file_type = "exe"
    first_seen = "2026-12-05 06:42:21"
  condition:
    hash.sha256(0, filesize) == "97514567bbc0ad4c55c78ad00252e166a5a0981221692e33b59d6d7efd84639f"
}

rule MalwareBazaar_unknown_023_5a566d27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a566d27f8244dc2defc15fe0d8a6eedd712242c71b18fe6e9d028e59ecc37be"
    family = "unknown"
    file_name = "agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-05 06:41:04"
  condition:
    hash.sha256(0, filesize) == "5a566d27f8244dc2defc15fe0d8a6eedd712242c71b18fe6e9d028e59ecc37be"
}

rule MalwareBazaar_unknown_024_e10b7801
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e10b780130976a531a95671cbad2136eb7ab5fe9adfddcac4b74952dd077bc0d"
    family = "unknown"
    file_name = "package_utilityV1.99.7z"
    file_type = "7z"
    first_seen = "2026-12-05 06:40:37"
  condition:
    hash.sha256(0, filesize) == "e10b780130976a531a95671cbad2136eb7ab5fe9adfddcac4b74952dd077bc0d"
}

rule MalwareBazaar_unknown_025_dad84ec6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762"
    family = "unknown"
    file_name = "dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762.bin"
    file_type = "zip"
    first_seen = "2026-12-05 06:26:54"
  condition:
    hash.sha256(0, filesize) == "dad84ec6bfdf8dae7f52d31437021220d64cce98f623712820c0412af6e4a762"
}

rule MalwareBazaar_unknown_026_1b9832cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b9832cd23ffa8fe73ddd7f8959c6eebea04ed6579deb96091490494c3c222c7"
    family = "unknown"
    file_name = "x86_64os"
    file_type = "elf"
    first_seen = "2026-12-05 06:19:05"
  condition:
    hash.sha256(0, filesize) == "1b9832cd23ffa8fe73ddd7f8959c6eebea04ed6579deb96091490494c3c222c7"
}

rule MalwareBazaar_Prometei_027_c6067745
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6067745030f2a15a72153f0676eee143e4f314ef96e62d8df9db2f93c806fc7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 06:19:03"
  condition:
    hash.sha256(0, filesize) == "c6067745030f2a15a72153f0676eee143e4f314ef96e62d8df9db2f93c806fc7"
}

rule MalwareBazaar_unknown_028_5762bc6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5762bc6a4549d6e823d196d168aed5d16387ef601f63242a8adc3fb850d4f511"
    family = "unknown"
    file_name = "1.6.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:52"
  condition:
    hash.sha256(0, filesize) == "5762bc6a4549d6e823d196d168aed5d16387ef601f63242a8adc3fb850d4f511"
}

rule MalwareBazaar_unknown_029_e60a1832
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e60a1832602003610a1fbdd8d39af8ac00230dd7f432d4bf20b18705022ec8bc"
    family = "unknown"
    file_name = "parasbagda-github-io-2.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:40"
  condition:
    hash.sha256(0, filesize) == "e60a1832602003610a1fbdd8d39af8ac00230dd7f432d4bf20b18705022ec8bc"
}

rule MalwareBazaar_unknown_030_8e85631f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e85631f3e9ebbb5c6d9088f419d1bc713433d4b3d6b6c2dcae3f2170af6bef2"
    family = "unknown"
    file_name = "github-io-pepitopere-polyodontal.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:26"
  condition:
    hash.sha256(0, filesize) == "8e85631f3e9ebbb5c6d9088f419d1bc713433d4b3d6b6c2dcae3f2170af6bef2"
}

rule MalwareBazaar_unknown_031_bed7af2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bed7af2fc2e984a13159a8b200f542af6041dfc2088a7d8d0c273955f8f82389"
    family = "unknown"
    file_name = "github_pepitopere_io_2.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:14"
  condition:
    hash.sha256(0, filesize) == "bed7af2fc2e984a13159a8b200f542af6041dfc2088a7d8d0c273955f8f82389"
}

rule MalwareBazaar_unknown_032_e8eb3c23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8eb3c23a6d458eb1634b2fbd242d2d46cfe699b3d69e039f8532508ae2a5315"
    family = "unknown"
    file_name = "App-1.1.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:59:02"
  condition:
    hash.sha256(0, filesize) == "e8eb3c23a6d458eb1634b2fbd242d2d46cfe699b3d69e039f8532508ae2a5315"
}

rule MalwareBazaar_unknown_033_c3effb8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3effb8a7449d49a17c5b605045c565398495de5a2a6fd140edfc55c31a915b9"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 05:53:46"
  condition:
    hash.sha256(0, filesize) == "c3effb8a7449d49a17c5b605045c565398495de5a2a6fd140edfc55c31a915b9"
}

rule MalwareBazaar_unknown_034_e9be8530
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9be8530a5a9ee658b0d18b8edba6b5b9fd4ae12c75d8f37b2cc16f0a8e41dc7"
    family = "unknown"
    file_name = "linux_arm"
    file_type = "elf"
    first_seen = "2026-12-05 05:53:34"
  condition:
    hash.sha256(0, filesize) == "e9be8530a5a9ee658b0d18b8edba6b5b9fd4ae12c75d8f37b2cc16f0a8e41dc7"
}

rule MalwareBazaar_unknown_035_e3e0cf26
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3e0cf2608e4fe5e513e2fa13f6cd9a1ccf229e637eee016ffa5bb02b283830e"
    family = "unknown"
    file_name = "mariogta.exe"
    file_type = "exe"
    first_seen = "2026-12-05 05:52:29"
  condition:
    hash.sha256(0, filesize) == "e3e0cf2608e4fe5e513e2fa13f6cd9a1ccf229e637eee016ffa5bb02b283830e"
}

rule MalwareBazaar_unknown_036_fbad07a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbad07a9792ae32c3544fd7c8f57d1afaaad88c847a1d6fa098cbb1f6651a5cb"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 05:52:21"
  condition:
    hash.sha256(0, filesize) == "fbad07a9792ae32c3544fd7c8f57d1afaaad88c847a1d6fa098cbb1f6651a5cb"
}

rule MalwareBazaar_unknown_037_e8f634e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8f634e0ab30ab7fc413a3de81287f0ec82ad4291f8754e13b9ba94b975a4758"
    family = "unknown"
    file_name = "linux_arm64"
    file_type = "elf"
    first_seen = "2026-12-05 05:52:09"
  condition:
    hash.sha256(0, filesize) == "e8f634e0ab30ab7fc413a3de81287f0ec82ad4291f8754e13b9ba94b975a4758"
}

rule MalwareBazaar_unknown_038_5bcc0f22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe"
    family = "unknown"
    file_name = "3.6-alpha.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:51:57"
  condition:
    hash.sha256(0, filesize) == "5bcc0f223ddd0e0858fe38c862fe82c5425d61b99881a8b8d5bf1d80be728fbe"
}

rule MalwareBazaar_GhostPulse_039_8ce826e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ce826e331b22eb099f375a3fbdd1ed1df32bf13ce108e0580b4949c033071e3"
    family = "GhostPulse"
    file_name = "Faceit.exe"
    file_type = "exe"
    first_seen = "2026-12-05 05:51:34"
  condition:
    hash.sha256(0, filesize) == "8ce826e331b22eb099f375a3fbdd1ed1df32bf13ce108e0580b4949c033071e3"
}

rule MalwareBazaar_unknown_040_9608e82d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9608e82d1982470eec5e39d5b804f93b2316e367540fa4e2145de8c5e26bc97f"
    family = "unknown"
    file_name = "ophiuroidean.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:51:13"
  condition:
    hash.sha256(0, filesize) == "9608e82d1982470eec5e39d5b804f93b2316e367540fa4e2145de8c5e26bc97f"
}

rule MalwareBazaar_unknown_041_61828aff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61828aff7dd80c4e4d11d0248b185584f343ace7b60727865394c2533abef668"
    family = "unknown"
    file_name = "v2.8.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:50:57"
  condition:
    hash.sha256(0, filesize) == "61828aff7dd80c4e4d11d0248b185584f343ace7b60727865394c2533abef668"
}

rule MalwareBazaar_unknown_042_0be1a6fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0be1a6fdef7787aea1ad35cb90b4f74c33fa278915025081e996a87aed39d0c6"
    family = "unknown"
    file_name = "Release-3.7-beta.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:50:39"
  condition:
    hash.sha256(0, filesize) == "0be1a6fdef7787aea1ad35cb90b4f74c33fa278915025081e996a87aed39d0c6"
}

rule MalwareBazaar_unknown_043_182795ba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "182795ba182a5f958b36ea3dbee123dcc3058780719d2c1bd7b5218445f30980"
    family = "unknown"
    file_name = "3.0-beta.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:50:02"
  condition:
    hash.sha256(0, filesize) == "182795ba182a5f958b36ea3dbee123dcc3058780719d2c1bd7b5218445f30980"
}

rule MalwareBazaar_unknown_044_3b24eb9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b24eb9ec16e876eaeddd44ea5410a9d0c4f64b5891c06e0843801aab13bc538"
    family = "unknown"
    file_name = "Application-1.8-beta.5.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:50"
  condition:
    hash.sha256(0, filesize) == "3b24eb9ec16e876eaeddd44ea5410a9d0c4f64b5891c06e0843801aab13bc538"
}

rule MalwareBazaar_unknown_045_c299dba7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c299dba7702c0c135943414328205693d95a93c3598bdfb70947b602e972b26d"
    family = "unknown"
    file_name = "App_v3.9.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:38"
  condition:
    hash.sha256(0, filesize) == "c299dba7702c0c135943414328205693d95a93c3598bdfb70947b602e972b26d"
}

rule MalwareBazaar_unknown_046_aee5f330
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aee5f330e65017b99cf507c538ca886ab6bdca3ff65cac25c494c26f480d7187"
    family = "unknown"
    file_name = "v1.0.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:26"
  condition:
    hash.sha256(0, filesize) == "aee5f330e65017b99cf507c538ca886ab6bdca3ff65cac25c494c26f480d7187"
}

rule MalwareBazaar_unknown_047_d2292733
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2292733905d08a89cdc1b6c48fa252ddf153341323f95f1de51e1e0d6ff65ad"
    family = "unknown"
    file_name = "3.7.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:13"
  condition:
    hash.sha256(0, filesize) == "d2292733905d08a89cdc1b6c48fa252ddf153341323f95f1de51e1e0d6ff65ad"
}

rule MalwareBazaar_unknown_048_5af05e1c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5af05e1ceeb15fcc2115887a9bcb2509b9538b16cb8c3a0b2a6799682ea7fc3b"
    family = "unknown"
    file_name = "Dist_v1.9-beta.5.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:49:01"
  condition:
    hash.sha256(0, filesize) == "5af05e1ceeb15fcc2115887a9bcb2509b9538b16cb8c3a0b2a6799682ea7fc3b"
}

rule MalwareBazaar_unknown_049_c4240b78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4240b78c76083886c77f452be8993c12c5fd28222cf605ba88dc6ba056646bd"
    family = "unknown"
    file_name = "Application_v3.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:47"
  condition:
    hash.sha256(0, filesize) == "c4240b78c76083886c77f452be8993c12c5fd28222cf605ba88dc6ba056646bd"
}

rule MalwareBazaar_unknown_050_60d90592
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60d9059211736a6b9f41afd57ff16e11f52f954b444ae843cccaa591153920e2"
    family = "unknown"
    file_name = "Dist-immigrator.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:34"
  condition:
    hash.sha256(0, filesize) == "60d9059211736a6b9f41afd57ff16e11f52f954b444ae843cccaa591153920e2"
}

rule MalwareBazaar_unknown_051_a2fba165
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2fba165c148e7e0474a2bbc8fbb21b471245207f40092db5ea18544441820f8"
    family = "unknown"
    file_name = "v1.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:20"
  condition:
    hash.sha256(0, filesize) == "a2fba165c148e7e0474a2bbc8fbb21b471245207f40092db5ea18544441820f8"
}

rule MalwareBazaar_unknown_052_36ee5734
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36ee57343c61427e0b4e447535afbb5f8fc6830a321f2b4831e0a17e470d7936"
    family = "unknown"
    file_name = "v1.6.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:48:02"
  condition:
    hash.sha256(0, filesize) == "36ee57343c61427e0b4e447535afbb5f8fc6830a321f2b4831e0a17e470d7936"
}

rule MalwareBazaar_unknown_053_8d831a99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d831a99d508f52bd0929a480cccb28656c8511eb2bc53788ec4cc82d81439b9"
    family = "unknown"
    file_name = "App-pronouncedly.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:47:49"
  condition:
    hash.sha256(0, filesize) == "8d831a99d508f52bd0929a480cccb28656c8511eb2bc53788ec4cc82d81439b9"
}

rule MalwareBazaar_unknown_054_38ac8111
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38ac8111801ce35cf6e15a0d39c29c2d3c65138d99b9ccd0d4242baeb731b4ed"
    family = "unknown"
    file_name = "3.8.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:47:36"
  condition:
    hash.sha256(0, filesize) == "38ac8111801ce35cf6e15a0d39c29c2d3c65138d99b9ccd0d4242baeb731b4ed"
}

rule MalwareBazaar_unknown_055_bfb184f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bfb184f19638f8df735e4270683e0022433bfe9299b3a6f0e811c7bf17db01a4"
    family = "unknown"
    file_name = "v2.5.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:47:11"
  condition:
    hash.sha256(0, filesize) == "bfb184f19638f8df735e4270683e0022433bfe9299b3a6f0e811c7bf17db01a4"
}

rule MalwareBazaar_unknown_056_d9495f8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9495f8b228fecb10687f13417bcb345cdf7cff20a6e90651f80ddfde1d2b27e"
    family = "unknown"
    file_name = "Application_v2.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:46:57"
  condition:
    hash.sha256(0, filesize) == "d9495f8b228fecb10687f13417bcb345cdf7cff20a6e90651f80ddfde1d2b27e"
}

rule MalwareBazaar_unknown_057_7bfa9d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7bfa9d035651b6c05a6ddd6e41d4db9823e36831e477eb2af199125c041bf0a1"
    family = "unknown"
    file_name = "v3.4.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:46:43"
  condition:
    hash.sha256(0, filesize) == "7bfa9d035651b6c05a6ddd6e41d4db9823e36831e477eb2af199125c041bf0a1"
}

rule MalwareBazaar_unknown_058_19f2fa50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19f2fa50cf8d7b450a0687a6d3efb8baf31650634af48b00c922ac43f1ae0cc8"
    family = "unknown"
    file_name = "v1.7.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:46:20"
  condition:
    hash.sha256(0, filesize) == "19f2fa50cf8d7b450a0687a6d3efb8baf31650634af48b00c922ac43f1ae0cc8"
}

rule MalwareBazaar_unknown_059_ba531e7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba531e7ba85820835bc0c6fc0202130227819e3156b3c201ba9204acac53e064"
    family = "unknown"
    file_name = "Latest-ironworks.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:59"
  condition:
    hash.sha256(0, filesize) == "ba531e7ba85820835bc0c6fc0202130227819e3156b3c201ba9204acac53e064"
}

rule MalwareBazaar_unknown_060_914f9585
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "914f9585f9cd6ad43d599d670fb819269c299dfdc9f4d53fb310c72a175dde5b"
    family = "unknown"
    file_name = "Latest-3.6.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:47"
  condition:
    hash.sha256(0, filesize) == "914f9585f9cd6ad43d599d670fb819269c299dfdc9f4d53fb310c72a175dde5b"
}

rule MalwareBazaar_unknown_061_c3dbd7fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3dbd7fdee8ecb05ded2e6178b3e506d58d551719cc6ba8734537b32376c2706"
    family = "unknown"
    file_name = "1.3.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:34"
  condition:
    hash.sha256(0, filesize) == "c3dbd7fdee8ecb05ded2e6178b3e506d58d551719cc6ba8734537b32376c2706"
}

rule MalwareBazaar_unknown_062_1694b4e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1694b4e9df333783bad419320de88c1003d7b58aab91ba299d1151ffebbf309e"
    family = "unknown"
    file_name = "Dist_2.0.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:23"
  condition:
    hash.sha256(0, filesize) == "1694b4e9df333783bad419320de88c1003d7b58aab91ba299d1151ffebbf309e"
}

rule MalwareBazaar_unknown_063_50db805f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "50db805f682c5899b501f748d109e533a717cefdf95c07c13c3ac8576e66d327"
    family = "unknown"
    file_name = "v3.7.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:45:00"
  condition:
    hash.sha256(0, filesize) == "50db805f682c5899b501f748d109e533a717cefdf95c07c13c3ac8576e66d327"
}

rule MalwareBazaar_unknown_064_53788845
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53788845760a846dda14aac511d0dbac59b1216f5ad8c07909d19af550bec702"
    family = "unknown"
    file_name = "Release_Ravindranath.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:44:43"
  condition:
    hash.sha256(0, filesize) == "53788845760a846dda14aac511d0dbac59b1216f5ad8c07909d19af550bec702"
}

rule MalwareBazaar_unknown_065_7a1cec34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7a1cec348d2b24620d7ffc898d11104330d2c7342a9e3f32851f0e0410475890"
    family = "unknown"
    file_name = "v2.1.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:44:31"
  condition:
    hash.sha256(0, filesize) == "7a1cec348d2b24620d7ffc898d11104330d2c7342a9e3f32851f0e0410475890"
}

rule MalwareBazaar_unknown_066_39e84c98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39e84c98d40ed00e0e0125b42cb4f31f1fe5b8f7aa0aea1e18653d6adb05d39a"
    family = "unknown"
    file_name = "1.1.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:44:19"
  condition:
    hash.sha256(0, filesize) == "39e84c98d40ed00e0e0125b42cb4f31f1fe5b8f7aa0aea1e18653d6adb05d39a"
}

rule MalwareBazaar_unknown_067_476c9191
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "476c9191c69d07611828d5a3089a861141b37c34dd39e8da46a4e67e2c506b3a"
    family = "unknown"
    file_name = "Dist-2.2.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:43:58"
  condition:
    hash.sha256(0, filesize) == "476c9191c69d07611828d5a3089a861141b37c34dd39e8da46a4e67e2c506b3a"
}

rule MalwareBazaar_unknown_068_844e87f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "844e87f1578191b713e36bd99476ee3bbb90bec8a076ab547ed40961dc768e93"
    family = "unknown"
    file_name = "io_parasbagda_github_1.9.zip"
    file_type = "zip"
    first_seen = "2026-12-05 05:43:46"
  condition:
    hash.sha256(0, filesize) == "844e87f1578191b713e36bd99476ee3bbb90bec8a076ab547ed40961dc768e93"
}

rule MalwareBazaar_HijackLoader_069_a07b9121
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a07b91215d6e870e9f9fc1e36946ef898573f161da335cdb741be8bc9f90b830"
    family = "HijackLoader"
    file_name = "hijackloaderpayload.tar"
    file_type = "tar"
    first_seen = "2026-12-05 05:42:14"
  condition:
    hash.sha256(0, filesize) == "a07b91215d6e870e9f9fc1e36946ef898573f161da335cdb741be8bc9f90b830"
}

rule MalwareBazaar_unknown_070_da8f5fbc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da8f5fbc8f9acc7e5b1c827187b091b9b0cc377c4d16e39a4e434ae5c8c6a804"
    family = "unknown"
    file_name = "darwin_arm64"
    file_type = "macho"
    first_seen = "2026-12-05 05:38:28"
  condition:
    hash.sha256(0, filesize) == "da8f5fbc8f9acc7e5b1c827187b091b9b0cc377c4d16e39a4e434ae5c8c6a804"
}

rule MalwareBazaar_unknown_071_f668e446
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f668e446d2559657cdbcdf09cd491a0b379a8b17354c87a411b5960841318e76"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 05:38:17"
  condition:
    hash.sha256(0, filesize) == "f668e446d2559657cdbcdf09cd491a0b379a8b17354c87a411b5960841318e76"
}

rule MalwareBazaar_HijackLoader_072_b5a47580
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5a475808f9b81627dab8a4df16ea4261db199e679ce7608567320cd641739b5"
    family = "HijackLoader"
    file_name = "dll.msi"
    file_type = "msi"
    first_seen = "2026-12-05 05:37:22"
  condition:
    hash.sha256(0, filesize) == "b5a475808f9b81627dab8a4df16ea4261db199e679ce7608567320cd641739b5"
}

rule MalwareBazaar_unknown_073_6c1ac805
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790"
    family = "unknown"
    file_name = "6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790.bin"
    file_type = "zip"
    first_seen = "2026-12-05 05:26:07"
  condition:
    hash.sha256(0, filesize) == "6c1ac805d19f746002b446157a86d1a605e37a3ee7fd742d2c828ec879737790"
}

rule MalwareBazaar_Prometei_074_0b523f0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b523f0d1fd1800e3a04013d9aabe3d306109f355c6e29e9c6f7232ce863e554"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-05 04:51:04"
  condition:
    hash.sha256(0, filesize) == "0b523f0d1fd1800e3a04013d9aabe3d306109f355c6e29e9c6f7232ce863e554"
}

rule MalwareBazaar_VShell_075_c4d46a8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4d46a8c10236706664af6835d7406caae04a5bb7946470a19eb28ac3cf89f95"
    family = "VShell"
    file_name = "c4d46a8c10236706.bin"
    file_type = "exe"
    first_seen = "2026-12-05 04:24:32"
  condition:
    hash.sha256(0, filesize) == "c4d46a8c10236706664af6835d7406caae04a5bb7946470a19eb28ac3cf89f95"
}

rule MalwareBazaar_Mirai_076_0823c900
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1"
    family = "Mirai"
    file_name = "0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1"
    file_type = "elf"
    first_seen = "2026-12-05 04:17:46"
  condition:
    hash.sha256(0, filesize) == "0823c90082fd72b06f912765a029909611a7443474b31977eb513ba0359195b1"
}

rule MalwareBazaar_Mirai_077_9d6c9d94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d"
    family = "Mirai"
    file_name = "9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d"
    file_type = "elf"
    first_seen = "2026-12-05 03:51:47"
  condition:
    hash.sha256(0, filesize) == "9d6c9d9406d99052d3fba555af0b13480e982082ff60cf82eea1d85a27702f3d"
}

rule MalwareBazaar_unknown_078_3c7d9073
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c7d90733207bf146718cda73fbe90825f1dbbdecfdf46765c74cbc4f57a0c3c"
    family = "unknown"
    file_name = "162.243.174.108"
    file_type = "sh"
    first_seen = "2026-12-05 03:51:22"
  condition:
    hash.sha256(0, filesize) == "3c7d90733207bf146718cda73fbe90825f1dbbdecfdf46765c74cbc4f57a0c3c"
}

rule MalwareBazaar_unknown_079_b70d2bf9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b70d2bf95ec978c5c88f864919698b24d117514f25f5a80cc1c560a64ad9d57b"
    family = "unknown"
    file_name = "162.243.174.108"
    file_type = "sh"
    first_seen = "2026-12-05 03:49:26"
  condition:
    hash.sha256(0, filesize) == "b70d2bf95ec978c5c88f864919698b24d117514f25f5a80cc1c560a64ad9d57b"
}

rule MalwareBazaar_unknown_080_3fd4b7d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a"
    family = "unknown"
    file_name = "3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a.exe"
    file_type = "exe"
    first_seen = "2026-12-05 03:39:39"
  condition:
    hash.sha256(0, filesize) == "3fd4b7d627ce25f88b684bad5524f2692d7696ca6e1351ddd34168bb5e4e616a"
}

rule MalwareBazaar_unknown_081_3f52b7cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f52b7cfe3df1cc52620c0f6f171e9777c19be41917312cd6b0f9623a531e3f7"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:33:36"
  condition:
    hash.sha256(0, filesize) == "3f52b7cfe3df1cc52620c0f6f171e9777c19be41917312cd6b0f9623a531e3f7"
}

rule MalwareBazaar_unknown_082_0615801c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac"
    family = "unknown"
    file_name = "0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:34"
  condition:
    hash.sha256(0, filesize) == "0615801c335477bb994196039bca1b9fe0d092a0b3a231dd3b5e3b0142e7cfac"
}

rule MalwareBazaar_unknown_083_089bfde0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50"
    family = "unknown"
    file_name = "089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:30"
  condition:
    hash.sha256(0, filesize) == "089bfde0c0eef2d5be6e98400987c3e83f7fb5abe689ac31aee9cab5dacd7a50"
}

rule MalwareBazaar_unknown_084_084d846a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387"
    family = "unknown"
    file_name = "084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:27"
  condition:
    hash.sha256(0, filesize) == "084d846a5f6c4871a012870513e8de028c1dc076f9b9d83b35ce2ef86acdd387"
}

rule MalwareBazaar_unknown_085_8373b2f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8373b2f40088221084f1951c868b02edd018c460f0ff79f466c2732ce5dc27aa"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:33:27"
  condition:
    hash.sha256(0, filesize) == "8373b2f40088221084f1951c868b02edd018c460f0ff79f466c2732ce5dc27aa"
}

rule MalwareBazaar_unknown_086_04f9d74f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8"
    family = "unknown"
    file_name = "04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:24"
  condition:
    hash.sha256(0, filesize) == "04f9d74f0c755619389a363cbb36f29508fc87abf0a9f09baee7ede67edd7be8"
}

rule MalwareBazaar_unknown_087_145fa24d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538"
    family = "unknown"
    file_name = "145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:20"
  condition:
    hash.sha256(0, filesize) == "145fa24d6d783c846bdf6a33315b0af14a930847f72e9cef8c30d35bf7e9b538"
}

rule MalwareBazaar_unknown_088_2261706f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756"
    family = "unknown"
    file_name = "2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:17"
  condition:
    hash.sha256(0, filesize) == "2261706fb621f21b6b098260830c1f223d49bf5aa705508702b8dcc728dc6756"
}

rule MalwareBazaar_unknown_089_25f1f5e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56"
    family = "unknown"
    file_name = "25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:13"
  condition:
    hash.sha256(0, filesize) == "25f1f5e73f58238c0e1be8e639e583371fa750e3eca9eb50e19554977c8c7c56"
}

rule MalwareBazaar_unknown_090_d861e047
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d861e04730e23e09ba07053c8ed8ef347272a8e7954d9b56cec7d1b0caf3d71a"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:33:11"
  condition:
    hash.sha256(0, filesize) == "d861e04730e23e09ba07053c8ed8ef347272a8e7954d9b56cec7d1b0caf3d71a"
}

rule MalwareBazaar_unknown_091_20b65972
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293"
    family = "unknown"
    file_name = "20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:09"
  condition:
    hash.sha256(0, filesize) == "20b65972e74d8f723ed7de183faf48b18367ebf21fcc0f5fa9d2ebf72f980293"
}

rule MalwareBazaar_unknown_092_2cbd551b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c"
    family = "unknown"
    file_name = "2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c"
    file_type = "elf"
    first_seen = "2026-12-05 03:33:05"
  condition:
    hash.sha256(0, filesize) == "2cbd551bf25f4d7d3a470e8580c7a2298fa54c366893fad7c14d421206e9993c"
}

rule MalwareBazaar_unknown_093_573adfc0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "573adfc01d2e6f47db44037716a2e648bc94eb20bca09980182fa3bc2992ba02"
    family = "unknown"
    file_name = "darwin_arm64"
    file_type = "macho"
    first_seen = "2026-12-05 03:32:53"
  condition:
    hash.sha256(0, filesize) == "573adfc01d2e6f47db44037716a2e648bc94eb20bca09980182fa3bc2992ba02"
}

rule MalwareBazaar_Mirai_094_3435620d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6"
    family = "Mirai"
    file_name = "3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:48"
  condition:
    hash.sha256(0, filesize) == "3435620d583a0e290d9d3080c75294d0d28de3d48351b6f8139f97de805cedf6"
}

rule MalwareBazaar_Mirai_095_31651d59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f"
    family = "Mirai"
    file_name = "31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:44"
  condition:
    hash.sha256(0, filesize) == "31651d593033ced1678cfe4cdef52b6a4db88c07d0fb33e67b3226d2479a5e3f"
}

rule MalwareBazaar_unknown_096_34bd32ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e"
    family = "unknown"
    file_name = "34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:40"
  condition:
    hash.sha256(0, filesize) == "34bd32ed39f973fdad42e04f44bb71c8981d600385f62daf06b729c69c82ee4e"
}

rule MalwareBazaar_unknown_097_fdbb4ff6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdbb4ff67c0fcf1ef807f82f944bd7ed731c6d95d0f5764f79b5e5bfe6ed35ff"
    family = "unknown"
    file_name = "darwin_amd64"
    file_type = "macho"
    first_seen = "2026-12-05 03:32:39"
  condition:
    hash.sha256(0, filesize) == "fdbb4ff67c0fcf1ef807f82f944bd7ed731c6d95d0f5764f79b5e5bfe6ed35ff"
}

rule MalwareBazaar_Mirai_098_30a0bbfd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9"
    family = "Mirai"
    file_name = "30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:35"
  condition:
    hash.sha256(0, filesize) == "30a0bbfd784aef9fd21ea6b3c731fd652b1e2af00b159f4036de375118f039e9"
}

rule MalwareBazaar_unknown_099_3f489c3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7"
    family = "unknown"
    file_name = "3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:27"
  condition:
    hash.sha256(0, filesize) == "3f489c3e6cb3c03ca74cc15f3c34da4fd3b0cd8675074433eb6537b6c46f94e7"
}

rule MalwareBazaar_unknown_100_3e037771
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85"
    family = "unknown"
    file_name = "3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85"
    file_type = "elf"
    first_seen = "2026-12-05 03:32:17"
  condition:
    hash.sha256(0, filesize) == "3e03777196706d6b0619abb760344439d9a29c10106f2941fb842990724c5d85"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
