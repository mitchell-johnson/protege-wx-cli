# protege-wx-cli

A command-line client for the **ICT Protege WX** controller that speaks the same
web-programming protocol the controller's built-in web interface uses — so you
can read and program areas, inputs, outputs, doors, keypads, users, schedules
and every other record from a terminal or a script, without the browser UI.

> **Unofficial.** This is an independent project, not affiliated with or endorsed
> by Integrated Control Technology. "Protege" is a trademark of its owner and is
> used here only to describe compatibility. Use it **only on controllers you own
> or are authorised to administer.** It requires a valid operator login — it is a
> client, not an exploit, and bypasses nothing.

> ⚠️ **It programs a live security/access-control system.** `list`/`get` are
> read-only; `set` and the control commands change configuration and state.
> Double-check record IDs before writing, and don't test destructive commands
> casually on a production panel.

## How it works

The controller serves its web UI over HTTP and accepts commands as an
AES-encrypted query string. Login is a SHA-1 challenge/response that never sends
your password over the wire — only `SHA-1(password)` is computed locally, then
combined with server-issued seeds to derive the AES session key. This client
reimplements that exactly (see [Protocol](#protocol)).

## Install

```bash
pip install -e .            # needs `cryptography`; `python-dotenv` optional
```

## Configure

Credentials come from the environment (never the command line). Put them in a
git-ignored `.env` (see `.env.example`):

```
WX_HOST=192.168.1.2
WX_USER=operator
WX_PASSWORD=your-password
```

## Usage

Tables accept short aliases (`areas`, `keypads`, `inputs`, `outputs`, `doors`,
`users`, …) or the full `GXT_*_TBL` name. Write and control commands prompt for
confirmation unless you pass `-y`/`--yes`, and refuse to run non-interactively
without it.

**Read (safe):**
```bash
wxweb login                       # verify credentials
wxweb info                        # session summary (time, licence, troubles)
wxweb tables                      # every record table: page, name, pk, flags
wxweb list areas                  # RecId → Name for a table
wxweb get keypads 1               # dump one record's fields
wxweb status areas                # live decoded status (areas/doors/inputs/outputs/…)
wxweb health                      # controller health values + active troubles
wxweb licence                     # licensed maximums
wxweb modules --typed             # connected hardware modules
wxweb events latest               # event log
wxweb operators                   # list operators
wxweb raw "Request&Type=System&SubType=LicenceLimits"   # escape hatch
```

**Write config (confirmed):**
```bash
wxweb set inputs 1 Area1=16 ZoneType1=42   # read-modify-write (resubmits full record)
wxweb create areas Name="New Area"
wxweb delete keypads 5
```

**Backup / restore:**
```bash
wxweb backup config.json               # dump the whole config to JSON (read-only)
wxweb backup config.json --no-sensitive   # omit the users table (PINs/cards)
wxweb restore config.json --dry-run    # show what differs, write nothing
wxweb restore config.json              # apply — only writes records that differ (confirmed)
wxweb restore config.json --table GXT_AREAS_TBL   # restore just one table
```
Restore compares each record against the panel and only writes the ones that
changed, so re-applying an unchanged backup is a no-op. A full backup contains
**user PINs and card numbers** — keep the file secret (or use `--no-sensitive`).

**Control a live system (confirmed):**
```bash
wxweb arm 16 away        # arm modes: away | home/stay | night/instant | force | force_instant
wxweb disarm 16
wxweb silence 16         # silence a sounding alarm
wxweb lock 1 ; wxweb unlock 1
wxweb output 112 on ; wxweb output 112 off ; wxweb output 112 30   # on / off / on-for-30s
wxweb bypass 3 [--permanent] ; wxweb unbypass 3
wxweb control doors 1 unlock_latched   # generic: any object/verb from the command tables
wxweb -y arm 16 away     # skip the confirmation prompt
```

`set` reads the record, applies your changes, and resubmits the full field set
(matching the web UI's save), so partial edits are safe.

## Record tables (common)

| Table | Contents |
|-------|----------|
| `GXT_AREAS_TBL`      | Areas (arm/disarm partitions) |
| `GXT_INPUTS_TBL`     | Inputs / zones — `Area1..Area4` + `ZoneType1..4` assign an input to areas |
| `GXT_INPUTTYPES_TBL` | Zone types (Instant, Delay, 24 Hour, …) |
| `GXT_OUTPUTS_TBL`    | Outputs (PGMs) |
| `GXT_DOORS_TBL`      | Doors |
| `GXT_KEYPADS_TBL`    | Keypads — `DefaultDisplayLineOne/Two`, `AreaThisLCDBelongsTo` |
| `GXT_USERS_TBL`      | Users |
| `GXT_ACCESSLEVELS_TBL` | Access levels |
| `GXT_SCHEDULES_TBL`  | Schedules |

`list` any table, then `get` a record to discover its exact field names.

## Protocol

Transport: HTTP `GET /PRT_CTRL_DIN_ISAPI.dll?<query>`.

**Login** (challenge/response, plaintext GETs):
1. Client picks a random 32-hex `SESSID` (also sent as a cookie).
2. `Command&Type=Session&SubType=InitSession&SessionID=<SESSID>` → `seed0`.
3. `CheckPassword` with
   `Name = SHA1(xor(user_lower, seed0+1))`,
   `Password = SHA1(xor(SHA1(pw), seed0))` → `seed1` (or `FAIL[:lockout]`).
4. `WXKey = SHA1(xor(SHA1(pw), seed1)).upper[:16]` — the AES-128 key.

**Commands** (encrypted): the query string is
`SESSID + HEX( IV(16 random) || AES128-CBC( PKCS7(payload + "&Sequence=") ) )`,
keyed by `WXKey`. Responses are `HEX( IV || AES128-CBC( PKCS7(plaintext) ) )`.

**Record verbs** (SubType = table name):
- List:   `Request&Type=List&SubType=<TBL>&str=<search>` → `id=name&id=name…`
- Detail: `Request&Type=Detail&SubType=<TBL>&RecId=<id>` → `field=value&…`
- Submit: `Command&Type=Submit&SubType=<TBL>&<fields…>&action=update&RecId=<id>` → `OK`

## Development

```bash
pip install -e ".[dev]"
pytest -q                   # offline crypto + client tests (no panel needed)
```

## License

MIT — see [LICENSE](LICENSE).
