# go-gp-card

Host-side GlobalPlatform card management for Go 1.26 and later. Build commands, parse registry and key metadata, prepare a Java Card CAP for loading, and protect APDUs with SCP03. An application supplies the card transport and provisioned keys.

The module builds with `CGO_ENABLED=0`. Its only dependency is [go-uicc](https://github.com/gomaja-labs/go-uicc), pinned in [go.mod](go.mod). No local checkout or replacement is required.

| Package | Purpose |
| --- | --- |
| [cmd](cmd) | SELECT, GET DATA, GET/SET STATUS, INSTALL, LOAD, DELETE, PUT KEY, STORE DATA, confirmations and short APDU chaining |
| [registry](registry) | Life cycles, three-octet privileges, E3 registry entries and toolkit menus |
| [keyset](keyset) | E0 inventory, E1 individual attributes, KCVs, key wrapping and erasure |
| [uicccfg](uicccfg) | SIM and UICC install parameters, toolkit limits, security levels, access domains and AES DAPs |
| [cap](cap) | CAP archives, component metadata, canonical load files, hashes, AES DAPs and numbered blocks |
| [scp03](scp03) | Explicit S8 and S16 channels with AES-128, AES-192 or AES-256 |
| [scp02](scp02) | Opt-in compatibility with deployed v2.3.1 cards using options `15` and `55` |

See [standards and verification scope](docs/standards.md) for editions, clauses, profile choices and limits.

## Read the key inventory

Select the intended security domain first. `cmd.SelectISD()` requests the default selection. Use `cmd.Select(id, false)` with an explicit AID when needed. AIDs are binary values. Parse printable input with `aid.FromHex`.

The example uses a [go-uicc card transmitter](https://github.com/gomaja-labs/go-uicc/tree/main/card) on the basic channel. Supply complete responses or pass through `61xx` and `6Cxx`. For a raw T=0 link that can return a bare case 4 warning, use `card.T0(tx)`. Leave automatic retries and GET RESPONSE disabled underneath it.

Share one `card.Session` per physical card. Its logical channels share a reservation across command fragments, Le corrections and GET RESPONSE. With a transmitter that lacks `card.Reserver`, serialize access across all channels yourself.

```go
package management

import (
	"context"

	"github.com/gomaja-labs/go-gp-card/cmd"
	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-uicc/apdu"
	"github.com/gomaja-labs/go-uicc/card"
)

func Inventory(ctx context.Context, tx card.Transmitter) ([]keyset.KeyInfo, error) {
	r, err := cmd.Transmit(ctx, tx, cmd.GetDataKeyInfo(), 0)
	if err != nil {
		return nil, err
	}
	if r.SW != apdu.SWSuccess {
		return nil, &apdu.StatusError{SW: r.SW}
	}
	return keyset.ParseKeyInfo(r.Data)
}
```

The request is `80 CA 00 E0 00`. On T=0, `cmd.Transmit` follows `61xx` with GET RESPONSE on the same logical channel. If a case 2 command (Le present, no command data) returns `6Cxx` without data, it corrects Le and retries once. `6C00` requests 256 bytes. Commands carrying data or a command MAC are never retried this way.

Parsers for data objects take response data with SW1/SW2 removed. `apdu.ParseResponse` splits a wire response. `StatusQuery.Parse` takes the whole response and checks the requested scope. On `6310`, repeat the same query with `Next = true`. `StatusQuery.ParseUICC` checks the extra UICC registry fields.

## Open an SCP03 channel

Select the domain, then supply its already diversified keys. `keyset.NewKey` copies the input slice. Construct a `keyset.KeySet` with the provisioned version and three equal-length AES keys identified by `01` (ENC), `02` (MAC) and `03` (DEK). This example requires S16 and full command and response protection. Select the profile supported by the card before starting a session.

```go
package management

import (
	"context"

	"github.com/gomaja-labs/go-gp-card/keyset"
	"github.com/gomaja-labs/go-gp-card/scp03"
	"github.com/gomaja-labs/go-uicc/aid"
	"github.com/gomaja-labs/go-uicc/card"
)

func Open(ctx context.Context, tx card.Transmitter, domain aid.AID, keys keyset.KeySet) (*scp03.Session, error) {
	s, err := scp03.New(scp03.Config{
		AID: domain, Keys: keys, Mode: scp03.S16,
		Level: scp03.CMAC | scp03.CDecryption | scp03.RMAC | scp03.REncryption,
	})
	if err != nil {
		return nil, err
	}
	if err := s.Open(ctx, tx); err != nil {
		s.Zero()
		return nil, err
	}
	return s, nil
}
```

`Open` generates a fresh challenge, collects the complete INITIALIZE UPDATE response across any `61xx` continuations, verifies the card and completes EXTERNAL AUTHENTICATE. Set `Keys.Version` to the actual nonzero key version, including a factory value such as `FF`. `FirstAvailable` sends selector `00` and still checks the returned version against the configured one.

Use `defer s.Zero()` after opening. Send commands with `s.Transmit(ctx, tx, command, limit)` and check the returned status. Prefer selecting R-MAC at EXTERNAL AUTHENTICATE. If R-MAC was off, the reply to `scp03.BeginRMAC` is itself unauthenticated. `scp03.EndRMAC()` restores the original level after a verified `9000`.

- With R-MAC active, SCP03 authenticates `9000`, `62xx` and `63xx`, and rejects bare `91xx` and `92xx`. Error statuses carry no R-MAC. After an error on an irreversible command, check the result with an authenticated GET STATUS before considering a retry.
- On a UICC, open a supplementary channel, select the domain there and set `Config.Channel` to the lease number. On the basic channel, INS `78` and `7A` also mean GET IDENTITY and EXCHANGE CAPABILITIES. For proactive commands, see [transport ordering](docs/standards.md#t0-and-assembled-responses).
- Keep one exchange in flight per channel. A timeout waiting for the card leaves the session intact. A failed GET RESPONSE leaves the original command's outcome uncertain and closes the session. Re-establish card state after an interrupted exchange. For manual `Wrap` and `Unwrap`, supply one complete short response.
- A zero limit permits 255 wire data bytes. Respect a smaller reader or card limit. `AllowChaining` lets builders accept longer DELETE, INSTALL and PUT KEY messages. Even with it off, padding or a MAC can force P1 bit 8 fragmentation. Budget with `s.MaxCommandData()` at the default limit. Pass the logical command directly to `Transmit` with both chaining flags clear.
- For deployed SCP02 cards call `scp02.New(scp02.LegacyOptIn, cfg)` followed by the same `s.Open(ctx, tx)`. These options use double-length 3DES and provide no response authentication. Neither protocol falls back automatically. Authentication-only operation requires `AllowPlaintext`.

## Load a CAP

1. Parse the ZIP (at most 4 MiB and 1,024 entries) with `cap.Parse` or `cap.ParseReader`. Select a component directory with `cap.ParseDirectory` for multi-package archives. Inspect `File.AID`, `Packages`, `Applets`, `Imports` and `Sizes`.
2. Compute `digest := file.LFDBHash()` for the default SHA-256 profile. Hash the unencapsulated components. The C4 header and any E2 DAPs are outside the digest. For other hash strengths or an included descriptor, use `file.Digest` with consistent load options.
3. Build `cmd.InstallForLoad` with the file AID, target domain and the required hash. Use `file.LFDB()` for the default C4 object or `file.BuildLoadFile` for DAPs. Prepare and validate the whole load before transmitting.
4. Call `cap.Split` with a block budget that reserves space for the negotiated MAC and padding. `s.MaxCommandData()` gives that budget for a 255-byte wire limit. Send each `cmd.Load(b.Number, b.Last, b.Data)` in order. Check SW and parse each confirmation.
5. Call `cmd.InstallForInstallAndMakeSelectable` with the executable module, instance AID, privileges and `uicccfg.Parameters`. A SIM toolkit configuration uses EF/CA. UICC parameters use a separate EA template. Supply only one of these forms.

[The end-to-end test](cap/workflow_test.go) checks the bytes of a complete signed, encrypted load and installation, including the response to each APDU. The CAP reader checks archive and component structure. Run the appropriate Java Card bytecode verifier before installation.

## Provision keys

`cmd.PutKey` takes a `PutKeyRequest`. Set `Keys.Version` to the new KVN. Leave `Replace` zero for addition or set it to the old KVN for replacement. PUT KEY limits both version numbers to `01–7F`. Use sequential identifiers for multiple keys. Set `AllowChaining` for a long command and let `Transmit` set P1 bit 8 on intermediate fragments.

Supply a complete E0 `Inventory` to reject detectable identifier collisions and incompatible replacements. Basic E0 encodes lengths of 256 bytes or more as zero. A matching type and a new length in that range pass the inventory check. Confirm the exact original length separately when replacing such a key.

| Protection context | Wrapping key |
| --- | --- |
| Remote creation or standalone replacement | Set `CommandVersion` to the packet KIc/KID version and use that version's DEK. Mark a standalone replacement with `Standalone`. |
| Remote change within a set | Use the original set's DEK, including during renumbering. Mark addition to an existing set with `AddToExisting`. |
| Active SCP03 or SCP02 | Use the independent copy returned by `s.DEK()`. Leave `CommandVersion` zero. |
| TLS PSK session | Use `keyset.TLSKeySet`, set `CommandVersion` to the session KVN and `DEK.PSKID` to the active PSK identifier. The DEK identifier must be one higher. |

AES requires an AES DEK of equal or greater length by default. This rule is mandatory for remote management. For AES identifier `02` in versions `01–0F` or `11`, specify `MACLength` of 4 or 8. Invalid key material or wrapping contexts return a `*keyset.ValidationError` without a command. After a successful status, use `cmd.ParsePutKeyResponse` and verify the returned version and ordered KCVs with `response.Verify(request.Keys)`. Authenticate the entire transaction independently of the three-byte KCVs.

**Local migration only.** To provision a new SCP03 set over an authenticated SCP02 session, obtain a DEK copy with `s.DEK()` and set `request.DEK.AllowLegacyMigration = true` on that request. This also permits a longer AES key under a shorter local SCP03 DEK. The new key has only the old DEK's protection during transfer. Use a trusted local connection and clear the copy afterward. `LegacyOptIn` alone leaves strict wrapping in force. Both `Remote` and `TLSKeySet` reject the migration flag.

For example, consider a packet secured by version `01` that replaces a three-key AES set `02` and renumbers it to `03`. Set `CommandVersion: 1`, `Replace: 2` and `Keys.Version` to `3`. Wrap all three keys under the **old** DEK of version `02`, including the replacement DEK itself. The response still uses the original packet security keys. [TestPutKeyRenumberAndVerify](cmd/putkey_test.go) shows the E0 inventory, complete APDU and expected KCV order.

Keys and sessions redact formatted output. Clear original inputs and copies from `Bytes()` yourself. Call `Zero()` on each owned key set, session and DEK copy when finished. Copies of the same `Key` share erasure. Finish concurrent uses first. Go cannot guarantee the erasure of compiler, runtime or cipher-internal copies.

## Verify

```sh
set -eu
gofmt -l .
~/go/bin/goimports -l .
go mod tidy -diff
go mod verify
go build ./...
go test ./... -count=1
CGO_ENABLED=0 go test -count=1 ./...
go test -race -count=1 ./...
go vet ./...
GOOS=linux GOARCH=386 go vet ./...
~/go/bin/staticcheck ./...
~/go/bin/golangci-lint run ./...
```

Run each fuzz target separately, including targets with the same name in different packages.

```sh
set -eu
for pkg in $(go list ./...); do
    targets=$(go test -list '^Fuzz' "$pkg")
    for target in $(printf '%s\n' "$targets" | awk '/^Fuzz/ { print $1 }'); do
        go test -run='^$' -fuzz="^${target}$" -fuzztime=2s "$pkg"
    done
done
```

[MIT license](LICENSE)
