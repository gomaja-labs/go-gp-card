# Standards and verification scope

This module implements the off-card commands, data structures and secure messaging described below. A card's optional features, key assignments, access rules and supported command sizes are deployment inputs. The host cannot infer them all from a version number.

## Editions and evidence

Sources checked on 19 December 2026.

| Source | Application |
| --- | --- |
| [GlobalPlatform Card Specification v2.4, GPC_SPE_034, November 2025](https://globalplatform.org/specs-library/card-specification/) | Target for current card management. The release description confirms removal of SCP02, deprecation of DES and RSA-1024, key purpose, and memory-management changes. |
| [GlobalPlatform v2.3.1.49 public review](https://globalplatform.org/wp-content/uploads/2025/05/GPC_CardSpecification_v2.3.1.49_PublicRvw.pdf) | Source for clause numbering and new fields in the v2.4 work, including E1, key purpose, the Self-Removal privilege and cumulative memory grants. |
| [GlobalPlatform Card Specification v2.3.1, March 2018](https://globalplatform.org/wp-content/uploads/2018/05/GPC_CardSpecification_v2.3.1_PublicRelease_CC.pdf) | Published compatibility baseline for the command set, registry, Java Card loading, DAPs and legacy Appendix E. |
| [GlobalPlatform UICC Configuration v2.0, GPC_GUI_010](https://globalplatform.org/specs-library/uicc-configuration-v2/) | Target UICC profile. The public catalogue establishes the edition. The explicit remote-management encodings below follow the public ETSI text. |
| [ETSI TS 102 226 V19.0.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/19.00.00_60/ts_102226v190000p.pdf) and [TS 102 225 V19.0.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102225/19.00.00_60/ts_102225v190000p.pdf) | Release 19 remote application management, security parameters and SCP80 key roles. |
| [Amendment D v1.2](https://globalplatform.org/specs-library/secure-channel-protocol-03-amendment-d-v1-2/) | SCP03 S8 and S16. Detailed references use the [v1.1.2.6 public review](https://globalplatform.org/wp-content/uploads/2019/12/GPC_2.3_D_SCP03_v1.1.2.6.pdf) §§4–7. |
| [Amendment B v1.2](https://globalplatform.org/specs-library/remote-application-management-over-http-amendment-b/) | PSK key transport. Detailed references use the [v1.1.2 release](https://globalplatform.org/wp-content/uploads/2018/06/GPC_2.2_B_RAM_over_HTTP_v1.1.2.pdf) §§3.3.2 and 3.8. |
| Oracle Java Card VM Specification [3.1](https://docs.oracle.com/en/java/javacard/3.1/jc-vm-spec/F12650_05.pdf) and [3.2](https://docs.oracle.com/en/java/javacard/3.2/jc-vm-spec/F74158_05.pdf) | CAP format versions, component structures and installation order in chapter 6, plus method invocation in §§7.5.55–56. |

A complete comparison with the final v2.4 text, the licensed UICC Configuration v2.0 and every amendment revision remains outstanding. The tests establish specific wire behavior and interoperability properties. They do not establish GlobalPlatform certification or conformance of an entire card. Card-side OPEN policy, VM execution, key diversification, reader drivers, transport protocols for OTA packets and provisioning infrastructure are outside this module.

## Registry and card commands

Unless qualified, Card Specification (GPCS) section numbers refer to v2.3.1 and ETSI TS 102 225/226 clauses refer to V19.0.0. The command builders return unprotected channel-zero APDUs. The secure channel supplies the channel number and messaging indication after computing the MAC.

| Implementation | Rules and scope |
| --- | --- |
| [registry](../registry/registry.go) | §§5, 6.6 and 11.1.1–2. Interpret state by object kind. A lock flag can preserve the underlying application state. Validate composite security domain privileges, reserved bits and incompatible management roles. Card-wide uniqueness and transition authority require registry context. |
| [Registry responses](../registry/status.go) and [queries](../cmd/query.go) | §§11.1.2, 11.3–4, 11.9. In SELECT A5, the known tags `73`, `9F6E` and `9F65` are singletons. Preserve repeated proprietary fields in `FCI.Extra`. GET STATUS uses P2 `02` or `03`. An unprojected issuer entry requires the Security Domain privilege and a valid card life cycle. Combined scopes and EA menu triples follow TS 102 226 §§8.2.1.6.0–1. `9F7F` is the deployed 42-byte CPLC convention. |
| [DELETE, LOAD, SET STATUS](../cmd/manage.go) | §§11.2, 11.6, 11.10. Specify the target and reach of deletion explicitly. LOAD numbers blocks from zero and uses P1 bit 8 for the last block. SET STATUS expresses a request. The card decides whether it is authorized. |
| [INSTALL](../cmd/install.go) | §11.5.2.3.1–7. Length-prefixed fields for load, install, make selectable, extradition, registry update and personalization. A combined load begins with P1/P2 `0E 01` and ends with `0E 03`. Use the combined install and make selectable operation for TS 102 226 §8.2.1.3.0. |
| [STORE DATA](../cmd/store.go) | §§11.1.11–12 and 11.11. DGI lengths below 255 use one byte. Larger lengths use `FF` and two bytes. BER and DGI segmentation retains the object header in the first fragment. Data encryption indicators describe the supplied values separately from secure messaging. |
| [UICC resources and file access](../cmd/uicc.go) | TS 102 226 §§8.2.1.6–8. `StatusQuery.ParseUICC` checks EA and the application menu. `FF21` wraps counters 81, 82 and 83, each limited to eight bytes by this host (GPCS v2.3.1 §11.3.3.1.2, review v2.3.1.49 §11.3.3.1.3). STORE DATA transfers a BE list of 4F identifiers. An empty forbidden list removes restrictions for the addressed third-party domain. |
| [Fragmentation](../internal/chain/chain.go) | §§11.1.4–5. Fragment after applying secure messaging. Preserve the final MAC in one APDU. For long DELETE, INSTALL and PUT KEY requests, enable `AllowChaining` and let `Transmit` set P1 bit 8 exclusively on intermediate fragments. LOAD and STORE DATA have their own block protocols. |
| [Confirmations](../cmd/query.go) | §§11.1.6, 11.2.3, 11.5.3 and 11.6.3. The single byte `00` signals no receipt. Otherwise parse the receipt, counter, unique data and optional token fields. Receipt verification and replay accounting belong to the issuer. |

### T=0 and assembled responses

The transmitter exchanges one APDU per call. Under [TS 102 221 V18.4.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/18.04.00_60/ts_102221v180400p.pdf) §§12.1.1 and C.1.4–6, a `61xx` continuation uses plain GET RESPONSE on the same logical channel. Both session types use this procedure in `Open`, including for INITIALIZE UPDATE. During secure messaging, verify the R-MAC on the assembled response (GPCS §11.1.5.2). The host limits each exchange to 256 continuation steps, 256 bytes per fragment and 65,536 assembled data bytes.

On an empty `6Cxx` response to a case 2 command, including GET DATA E0 or GET RESPONSE, retry that APDU once with Le set to SW2 (`00` means 256). Return a second `6Cxx` to the caller. A transport error, command data, absent Le or any response data precludes this retry.

GPCS §11.1.6 table 11-13 lists receipt lengths through `81 FF`. A 255-byte confirmation with that prefix occupies 257 bytes. As a compatibility extension, `ParseConfirmation` accepts reassembled responses up to 65,536 bytes, including canonical `82` lengths of 256 or more on the confirmation and receipt. For example, `82 01 0E` introduces a 270-byte body. The remaining fields keep their one-byte lengths. This parser limit does not change the command-specific limits on cards, including the 256-byte LOAD response limit in §11.6.3.1.

## UICC INSTALL parameters

[Parameter encoding](../uicccfg/parameters.go) follows Card Specification §11.5.2.3.7 and TS 102 226 §§8.2.1.3.1–2. C9 is mandatory for an installation, even when empty. Use EF/C6 only for load. Quotas C6–C8 switch from two to four bytes above 32,767. Cumulative grants 82 and 83 also allow four bytes below that boundary.

SIM parameters occupy EF/CA. UICC parameters occupy EA at the same level as EF. The two forms are mutually exclusive. Immediate EA children have single-octet BER lengths. Their internal counts and length fields are unsigned octets. [Toolkit validation](../uicccfg/toolkit.go) implements §§8.2.1.3.2.1–8.

- Enforce nonzero priority, at most eight timers, seven channels, eight service entries and unique nonzero menu identifiers.
- Encode distinct three-octet TARs. The field holds up to 85 TARs before enclosing length limits. `TARFromAID` requests the explicit zero-length case in §8.2.1.3.2.7. Card-wide TAR collisions require the live registry.
- Validate the minimum SPI1 form against TS 102 225 §5.1.1 and compare integrity, ciphering and counter requirements independently. The caller validates the actual command packet. Proprietary MSL encodings are preserved without inferring their security semantics.
- Validate access domain parameters and ADF-only local PIN use. [Toolkit and domain DAPs](../uicccfg/dap.go) use the AES key of version `11`, identifier `02`, and the provisioned four- or eight-byte MAC length per §§8.2.1.3.2.2.3 and 8.2.1.3.2.5.3.

## Key inventory and PUT KEY

[Key information](../keyset/keyinfo.go) follows §§11.1.8 and 11.3.3.1.1. Each E0 contains C0 entries in card order. A basic length of `00` represents 256 bytes or more. A replacement must match the type and reach that threshold. Use an extended record to check the exact two-byte length. Extended E0 also carries usage and access. [Individual key information](../keyset/individual.go) follows the v2.4 public review (v2.3.1.49) §11.3.3.1.2 for E1, including key purpose and component attributes.

F0 replaces the component length with a curve parameter reference. GPCS v2.3.1 §B.4.1, cited by the E0 text, covers curve parameters and key lengths. GPCS v2.4 §B.4.2 (public review v2.3.1.49) and v2.3.1 §B.4.2 specify the reference encoding. Bit 8 of the first octet selects a second octet.

The UICC profile uses `01–0F` for SCP80, `20–2F` for SCP02, `30–3F` for SCP03 and `40–4F` for SCP81. TS 102 225 annex A.1 defines the SCP80 assignment. Version `70` is reserved for a token verification key, so `Protocol()` reports `Unknown`. These mappings are hints. Channel establishment checks the protocol and the complete returned version.

[PUT KEY](../cmd/putkey.go) uses the basic symmetric format of §§11.8.2–3. P1 selects addition or replacement. P2 holds the first identifier and the multiple-key bit. Both old and new KVN values are limited to `01–7F`, with P1 `00` for addition. The authenticated local DEK can belong to a factory version outside this range. Responses carry the new KVN followed by the ordered, unprefixed KCVs. Supply the complete inventory to check replacement type, size and collisions.

[Wrapping](../keyset/wrap.go) and [KCVs](../keyset/key.go) follow the protocol context.

| Type | Encoding and source |
| --- | --- |
| AES `88` | TS 102 226 §§8.2.1.5.0–1. Remote provisioning requires an AES DEK with at least the target width. Use zero-IV CBC, pad only to the next block if needed, include clear length, and append the MAC length only for identifier `02` in `01–0F` or `11`. GPCS v2.3.1 §B.6 and public review v2.3.1.49 §B.8 specify the first three bytes of an AES block encryption of sixteen `01` bytes. |
| PSK-TLS `85` | Amendment B v1.1.2 §§3.8–3.8.3. Carry the original length, right-pad with random bytes as necessary and use the first three SHA-1 bytes of the original PSK for the KCV. A TLS-session DEK uses CBC, the session KVN and PSK identifier plus one (§3.3.2). |
| Legacy DES `80` | TS 102 226 V19.0.0 §8.2.1.5.2 marks this deprecated. [V17.0.0 §8.2.1.5.2](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/17.00.00_60/ts_102226v170000p.pdf) and Card Specification v2.3.1 §§B.6 and E.4.7 describe the legacy ECB contexts. The KCV uses the first three bytes of triple DES encryption of eight zero bytes. Only double and triple length values are supported. |

TS 102 226 §8.2.1.5.0 requires static DEK identifier `03` for remote packets. Changes within a set use the original set's DEK. Creation and standalone replacement use the packet's KIc/KID version. The enclosing packet implementation must retain the original packet security keys for the response.

GPCS v2.3.1 §11.8.2.3.4 recommends an equal or stronger AES DEK. Both local modes enforce this recommendation by default. A deliberate migration may set `DEK.AllowLegacyMigration` on a local copy. Explicit SCP02 uses the existing 3DES S-DEK in ECB mode (§E.4.7). SCP03 uses its existing AES Key-DEK in zero-IV CBC mode (Amendment D review v1.1.2.6 §6.2.8), including when moving to a longer AES key. During transfer, protection is limited to that of the existing DEK. The flag affects only AES targets and does not change identifier, KCV or inventory checks. `Remote` and `TLSKeySet` reject this flag on wrap and unwrap. TS 102 226 §8.2.1.5.1 always applies to remote AES provisioning.

## CAP and load data

The [reader](../cap/parse.go) accepts CAP **format** 2.1, 2.2 and 2.3, including extended 2.3. Java Card **platform** 3.1 introduced the 2.3 format. The ZIP reader limits the input to 32 MiB, 1,024 entries, 8 MiB per component and 16 MiB total component content. It checks paths, sizes, CRCs, [structural references](../cap/components.go) and [metadata](../cap/metadata.go) using JCVM §§6.2, 6.4–16.

An internal `CONSTANT_StaticMethodref` may point to a static method, a constructor or a private instance method. JCVM 3.1/3.2 §§6.8.3 and 7.5.55–56 describe the uses by `invokespecial` and `invokestatic`. The target must be concrete. The separate Export component check retains the static or constructor requirement.

Card Specification §A.1 adopts the Java Card reference load order. In the linked JCVM editions, §6.2 defines the component model and §6.3 lists the order. [Load assembly](../cap/load.go) concatenates Header, Directory, Import, Applet, Class, Method, StaticField, Export, ConstantPool, RefLocation, StaticResources and optionally Descriptor. Absent components are omitted. Debug and proprietary components stay off the load path.

Sections C.2–3 define the digest and signature input. Hash the exact ordered component bytes, including their component headers. Prepend optional E2 DAP blocks to the C4 data object only after hashing. [AES DAPs](../cap/dap.go) use full AES-CMAC and enforce the minimum SHA-2 digest size from table C-3. Match the hash to the strongest applicable DAP and token requirements. At most 256 numbered LOAD blocks fit one sequence.

## Secure messaging

[SCP03](../scp03) follows Amendment D public review v1.1.2.6 §§4.1.5, 5.1, 6.2 and 7.1. Session key derivation uses the prescribed counter-mode CMAC input. S8 and S16 transmit 8 and 16 bytes respectively. Both retain a full 16-byte command chaining value. Command encryption advances the counter on each command, including an empty one. Response encryption separates the IV direction. Verify the response MAC over ciphertext and status before decrypting. The supported security levels are `00`, `01`, `03`, `11`, `13` and `33`.

[BEGIN and END R-MAC SESSION](../scp03/rmac.go) follow Amendment D review v1.1.2.6 §§7.1.3–4. The normalized class must be `80`. Reject `90` and nested BEGIN commands before changing channel state. BEGIN omits Le by default (table 7-8). For a `13` to `33` upgrade, Le 256 is also accepted to receive the R-MAC at the previous level (§7.1.3.6). END still requires the current R-MAC. Only a successful authenticated response commits the change when R-MAC is active.

[Legacy SCP02](../scp02) is isolated to Card Specification v2.3.1 §§E.1.1, E.4 and E.5. Explicit `15` and `55` use separate double-length DES keys, a sequence counter, modified command headers, retail MAC, encrypted previous ICV and optional command encryption. Option `55` verifies the pseudo-random challenge against the invoking AID. The host must know the option in advance. These options lack R-MAC.

The [channel](../internal/sm/channel.go) reserves both handshake steps during `Open`. It checks the returned nonzero KVN against the configured octet, including factory values such as `FF`. `FirstAvailable` only changes the P1 selector to `00` (GPCS v2.3.1 §E.5.1.3 and Amendment D review v1.1.2.6 §7.1.1.3).

For a manual handshake, `ExternalAuthenticate` returns a status error on `61xx` and keeps the original challenge pending. Collect the rest, then pass the complete response to the same method. Once authenticated, use `Transmit` for response chaining. Passing a partial response to `Unwrap`, failing authentication or losing the transport mid-exchange invalidates the session. Check the returned card status separately.

Primitive references include [FIPS 197, 2023 update](https://csrc.nist.gov/pubs/fips/197/final), [SP 800-38A §§6.1–2](https://csrc.nist.gov/pubs/sp/800/38/a/final), [SP 800-38B §6](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final), [SP 800-108 Rev. 1 Update 1 §4.1](https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final) and [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final). SHA-1 is confined to the PSK check value.

## Reproducible checks

- [C2T captures](../keyset/keyinfo_test.go) replay the supplied ISD-R and GP-ISD E0 response bodies. They cover eight and six entries, including the SCP81 PSK and DES pair. No physical card is needed for these tests.
- [PUT KEY tests](../cmd/putkey_test.go) check 71, 119 and 119 data bytes for three AES-128, AES-192 and AES-256 keys respectively, including the eight-byte KID MAC setting. They also check typed failures for a DES DEK or a short AES DEK.
- [CMAC tests](../internal/cmac/cmac_test.go) use [NIST's AES-CMAC examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf). The secure-channel and [load workflow](../cap/workflow_test.go) tests use synthetic keys and independent expected APDU bytes.
- [Dependency tests](../deps_test.go) inspect the module graph and package imports, including files selected only under other build constraints. The [verification commands](../README.md#verify) include race, 32-bit vet and per-target fuzz runs.

### Independent CAP cross-checks

The 19 December 2026 cross-check covered three small samples and 37 distinct release builds (19 Satochip, three SeedKeeper and 15 Status Keycard). The table includes one release per applet family. The check compared `LFDBHash()` with a separate SHA-256 calculation over the original component files in JCVM §6.3 order, excluding Descriptor. The repository tests use synthetic fixtures and do not download these archives.

| Archive | ZIP bytes | ZIP SHA-256 | Load bytes | LFDB SHA-256 |
| --- | ---: | --- | ---: | --- |
| [Empty_0102030405_8d5ac9e2_2.2.1.cap](https://github.com/martinpaljak/GlobalPlatformPro/blob/5d8b0960265cd3b7f598e479f90b160be59ea519/tests/Empty_0102030405_8d5ac9e2_2.2.1.cap) | 4411 | `107ed9e70410ddf6b52bce7dd761a750ec91a421d30a0f636353ecc04f729195` | 211 | `8d5ac9e226e3f0a89457fb078470a9378daed8b96ba6cbe839513cdf08d27a38` |
| [javatest.cap](https://github.com/benallard/caprunner/blob/bcb540ca9d84f0da5cc3834a4202bf600f1a8e7b/test/javatest/javacard/javatest.cap) | 14968 | `cd91ff1e915c44bcf8af4e9c5eb95dcc02e55a14cec480b32b5db82f2422fffd` | 1643 | `bb22eeffda2043705d44735a86210a11c64823d8a92ef93666caea9a341e2d02` |
| [helloworld.cap](https://github.com/kaoh/globalplatform/blob/40a9e9be5c15bd99519b6f2983eca60fe5ef6cf5/globalplatform/src/helloworld.cap) | 2449 | `728ea21d93b4306c29b779c033a1081659ed0e69eeb1077de80481d8f9652d97` | 247 | `9c8e7f3da89b91426b0f4293a23ddb639cabff9f68bf8c3e8eb8c9bb4f71f6a4` |
| [satochip-v0.16-0.2.cap](https://github.com/Toporin/SatochipApplet/releases/download/v0.16-0.2/satochip-v0.16-0.2.cap) | 99166 | `4a3d2ef537eebed8aaadc31c2fdaeef9fd42db0e08b65c4355940d0dba715a40` | 19107 | `a0b159ee31c359f294739516df7ce0bed56258a355dba7dd9592216afceb96b1` |
| [SeedKeeper-Ndef-v0.2-0.1.cap](https://github.com/Toporin/Seedkeeper-Applet/releases/download/v0.2-0.1/SeedKeeper-Ndef-v0.2-0.1.cap) | 125154 | `ef776360415ee0c64881b1e36339ffba815231aab2406014559d18fdaa632c9b` | 18681 | `e72af1482b0b57bc79bed7ecdbb2b13703d9a5b86657e0244468e5cab993c0c2` |
| [keycard_v4.0.1.cap](https://github.com/keycard-tech/status-keycard/releases/download/4.0.1/keycard_v4.0.1.cap) | 102192 | `2ed09a5b799b8553d12091de7b034b03bcb0c0f80f52397f48b5d9e2b0465561` | 13314 | `7c6fb76790519223e0dcef7abdb826cc3f1fae66fba1b18ce1c785180bdc21a6` |
