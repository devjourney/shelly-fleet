# shelly-fleet

Utilities for scanning a subnet for Shelly devices, collecting device status, checking/applying stable firmware updates, and backing up/restoring device configurations.

## Requirements

- Python 3.10+
- Network access to your Shelly devices

Install dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Project utilities

- `scan-subnet.py` — discover Shelly devices and write `devices.csv`
- `get-status.py` — call `Shelly.GetStatus` for devices in a CSV and write flattened status CSV
- `check-for-update.py` — check stable firmware updates, optionally trigger stable updates
- `wifi-report.py` — collect WiFi config fields (`ap/sta/sta1`) from `WiFi.GetConfig`
- `cloud-report.py` — collect cloud config/status from `Cloud.GetConfig` and `Cloud.GetStatus`
- `disable-matter.py` — disable Matter protocol using `Matter.GetConfig` and `Matter.SetConfig`
- `update-time-settings.py` — audit or standardize timezone, coordinates, and SNTP server using `Sys.GetConfig` and `Sys.SetConfig`
- `backup-device.py` — create, reboot to generate, and download a configuration backup archive from a single device using `Sys.CreateBackup`, `Shelly.Reboot`, and `Sys.DownloadBackup`
- `restore-device.py` — validate compatibility and encryption key requirements, upload a backup archive, and restore it to a single device using `Sys.UploadBackup` and `Sys.RestoreBackup`

Shared code lives in `common/`.

### Authentication (`--password` and `SHELLY_PWD`)

For all scripts that communicate with password-protected devices (`get-status.py`, `check-for-update.py`, `wifi-report.py`, `cloud-report.py`, `disable-matter.py`, `update-time-settings.py`, `backup-device.py`, `restore-device.py`):

- `--password` is **optional**.
- If `--password` is provided on the command line, it is used for all authenticated requests.
- If `--password` is omitted, the script checks the `SHELLY_PWD` environment variable and uses it if set.

```bash
export SHELLY_PWD='YOUR_PASSWORD'
```

---

## 1) scan-subnet.py

Discover Shelly devices by probing `http://<ip>/shelly`.

### Usage

```bash
# Use default subnet 192.168.1.0/24
python3 scan-subnet.py devices.csv

# Use explicit subnet
python3 scan-subnet.py 192.168.10.0/24 devices.csv
```

### Output CSV columns

- `ip`
- `generation`
- `model_or_type`
- `app`
- `id_or_mac`
- `version`
- `auth_enabled`
- `name`

Script prints summary to stderr, including how many discovered devices have auth disabled.

---

## 2) get-status.py

Reads a device CSV and calls `http://<ip>/rpc/Shelly.GetStatus` for each device.

- Handles digest auth (username/password)
- Flattens JSON response keys under `status.*`
- Writes one row per input device

### Usage

```bash
python3 get-status.py devices.csv status.csv
```

With auth:

```bash
python3 get-status.py devices.csv status.csv --username admin --password 'YOUR_PASSWORD'
```

Verbose failures:

```bash
python3 get-status.py devices.csv status.csv --verbose
```

### Arguments

- positional:
  - `input_csv`
  - `output_csv`
- optional:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--verbose`

---

## 3) check-for-update.py

Checks stable update availability using:

- `Shelly.CheckForUpdate?stage=stable`

Optionally authorizes update using:

- `Shelly.Update?stage=stable`

When updates are applied, the script waits/polls for reboot completion and re-checks update status.

### Usage

Check only (prints devices with available stable updates as CSV to stdout):

```bash
python3 check-for-update.py devices.csv > updates.csv
```

With auth and verbose diagnostics:

```bash
python3 check-for-update.py devices.csv --username admin --password 'YOUR_PASSWORD' --verbose
```

Apply stable updates where available:

```bash
python3 check-for-update.py devices.csv \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --apply-update
```

Tune timeout/wait behavior:

```bash
python3 check-for-update.py devices.csv \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --apply-update \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --update-initial-wait 15 \
  --update-poll-interval 5 \
  --update-wait-timeout 420
```

### Arguments

- positional:
  - `input_csv`
- optional auth/transport:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`
- update behavior:
  - `--apply-update`
  - `--update-initial-wait` (default `10.0`)
  - `--update-poll-interval` (default `5.0`)
  - `--update-wait-timeout` (default `300.0`)

### Runtime behavior notes

- Progress is emitted to stderr as each device completes, e.g. `[12/64] 192.168.1.40: updated`
- Output CSV on stdout contains only devices that still have updates available (or were not updated)
- Errors are summarized on stderr at the end

---

## 4) wifi-report.py

Reads a device CSV and calls `http://<ip>/rpc/WiFi.GetConfig` for each device.

Reports the following configuration fields from the payload:

- `ap.enable`
- `sta.enable`
- `sta.ssid`
- `sta1.enable`
- `sta1.ssid`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

```bash
python3 wifi-report.py devices.csv --password 'YOUR_PASSWORD' > wifi-report.csv
```

With verbose diagnostics and relaxed timeouts:

```bash
python3 wifi-report.py devices.csv \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --verbose > wifi-report.csv
```

### Arguments

- positional:
  - `input_csv`
- optional:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`

---

## 5) cloud-report.py

Reads a device CSV and calls both:

- `http://<ip>/rpc/Cloud.GetConfig`
- `http://<ip>/rpc/Cloud.GetStatus`

Outputs a CSV report with:

- `cloud.enable`
- `cloud.server`
- `cloud.connected`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

Use `--status-enabled-only` to filter output to devices where `Cloud.GetStatus` reports `enabled=true`.

### Usage

```bash
python3 cloud-report.py devices.csv --password 'YOUR_PASSWORD' > cloud-report.csv
```

Only rows where `Cloud.GetStatus.enabled` is `true`:

```bash
python3 cloud-report.py devices.csv --password 'YOUR_PASSWORD' --status-enabled-only > cloud-report.csv
```

With verbose diagnostics and relaxed timeouts:

```bash
python3 cloud-report.py devices.csv \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --status-enabled-only \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --verbose > cloud-report.csv
```

### Arguments

- positional:
  - `input_csv`
- optional:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--status-enabled-only` (only include rows where `Cloud.GetStatus.enabled == true`)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`

---

## 6) disable-matter.py

Reads a device CSV and disables Matter on each device:

1. Calls `http://<ip>/rpc/Matter.GetConfig`
2. If Matter is enabled, calls `http://<ip>/rpc/Matter.SetConfig` with `enable=false`
3. Calls `Matter.GetConfig` again to confirm the setting changed

If a device does not implement Matter and returns `404` / `No handler for Matter.GetConfig`, the script marks it as unsupported and continues.

Outputs a CSV report with:

- `matter_enabled_before`
- `matter_enabled_after`
- `set_called`
- `changed`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

```bash
python3 disable-matter.py devices.csv --password 'YOUR_PASSWORD' > disable-matter.csv
```

With verbose diagnostics and relaxed timeouts:

```bash
python3 disable-matter.py devices.csv \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --timeout 8 \
  --connect-timeout 5 \
  --read-timeout 15 \
  --verbose > disable-matter.csv
```

### Arguments

- positional:
  - `input_csv`
- optional:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`

---

## 7) update-time-settings.py

Reads a device CSV and audits or standardizes time settings on each device using:

1. `http://<ip>/rpc/Sys.GetConfig` to read current `location` (`tz`, `lat`, `lon`) and `sntp.server`
2. `http://<ip>/rpc/Sys.SetConfig` (only when at least one requested setting differs from the current device configuration)
3. `http://<ip>/rpc/Sys.GetConfig` again to verify the updated values

Note: Browser-side web UI preferences (12/24-hour time format, date format, and "use local browser time") are not exposed by the Shelly `Sys` RPC API and cannot be set via this script.

Outputs a CSV report with:

- `tz_before`, `tz_after`
- `lat_before`, `lat_after`
- `lon_before`, `lon_after`
- `sntp_server_before`, `sntp_server_after`
- `set_called`
- `changed`
- `restart_required`

Also includes `ip`, `name`, `auth_required`, and `error` columns.

### Usage

Audit current time settings without making changes:

```bash
python3 update-time-settings.py devices.csv > time-report.csv
```

Standardize timezone, coordinates, and SNTP server (using `SHELLY_PWD` or `--password`):

```bash
python3 update-time-settings.py devices.csv \
  --tz America/New_York \
  --lat 40.7128 \
  --lon -74.0060 \
  --sntp-server time.cloudflare.com > time-updates.csv
```

Update only the SNTP server with verbose diagnostics:

```bash
python3 update-time-settings.py devices.csv \
  --sntp-server time.cloudflare.com \
  --verbose > time-updates.csv
```

### Arguments

- positional:
  - `input_csv`
- optional:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--tz` (IANA timezone name, e.g. `America/New_York`)
  - `--lat` (location latitude in degrees)
  - `--lon` (location longitude in degrees)
  - `--sntp-server` (SNTP/NTP server hostname or IP; empty string `""` to disable)
  - `--timeout` (default `4.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`

---

## 8) backup-device.py

Unlike the CSV-based fleet utilities above, `backup-device.py` operates on a **single** Gen2+ Shelly device specified by IP address or `*.local` mDNS hostname:

1. Queries `/shelly` and `Sys.GetStatus` to identify the device's friendly name, IP address, firmware version, and provisioning state (backup RPCs require provisioning state `complete` or `locked`)
2. Calls `http://<host>/rpc/Sys.CreateBackup` to stage backup creation for the next boot
3. Calls `http://<host>/rpc/Shelly.Reboot` so the device reboots and writes the backup archive while the filesystem is quiet
4. Polls `http://<host>/rpc/Sys.GetStatus` with relaxed timeouts until the reboot completes (`restart_required=false`) and the new `backup` metadata is ready
5. Downloads the backup archive in base64-encoded chunks via `http://<host>/rpc/Sys.DownloadBackup`, validates the ZIP archive, and saves it to the caller-specified folder

### Backup file naming

Saved files always follow the naming scheme:

```text
<YYYYMMDD-HHMMSS>_<ip-with-dashes>_<friendly_name_with_underscores>.zip
```

For example:

```text
20261128-083000_192-168-1-50_Living_Room_Plug.zip
```

If `--encrypt` is specified, `Sys.CreateBackup?encrypt=true` is used and the generated AES-128 decryption key is written alongside the archive as `<backup_filename>.key` (permissions `0600`).

### Usage

Back up a device by IP address (using `SHELLY_PWD` or `--password`):

```bash
python3 backup-device.py 192.168.1.50 output/backup
```

Back up a device by `*.local` mDNS hostname with explicit password:

```bash
python3 backup-device.py shellyplugusg4-aabbccddeeff.local output/backup \
  --username admin \
  --password 'YOUR_PASSWORD'
```

Create an encrypted backup with verbose progress and custom reboot/HTTP timeouts:

```bash
python3 backup-device.py 192.168.1.50 output/backup \
  --encrypt \
  --timeout 20 \
  --reboot-initial-wait 10 \
  --reboot-poll-interval 3 \
  --reboot-wait-timeout 240 \
  --verbose
```

### Arguments

- positional:
  - `host` (device IP address or `*.local` mDNS hostname)
  - `output_dir` (folder path where the backup `.zip` file will be saved)
- optional auth/transport:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `15.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`
- backup/reboot behavior:
  - `--encrypt` (request AES-128 encrypted archive and save `<backup>.key`)
  - `--reboot-delay-ms` (default `1000`)
  - `--reboot-initial-wait` (default `8.0`)
  - `--reboot-poll-interval` (default `3.0`)
  - `--reboot-wait-timeout` (default `180.0`)
  - `--chunk-size` (default `1024`)

### Runtime behavior notes

- Progress messages are written to **stderr**; the saved backup file path is printed to **stdout** on success.

---

## 9) restore-device.py

Restores a backup `.zip` archive (unencrypted or AES-128 encrypted) onto a single Gen2+ Shelly device specified by IP address or `*.local` mDNS hostname:

1. **Local pre-flight archive & key validation** (before contacting the device):
   - Verifies that `backup_zip` is a valid ZIP archive containing Shelly's unencrypted `manifest.json`
   - Detects whether the archive is encrypted via both `manifest.json` (`"encrypt": true`) and ZIP entry encryption flags (`flag_bits & 0x1`)
   - Infers the decryption key file path as `<backup_zip>.key` and aborts immediately if a required `.key` file is missing or empty
   - Checks whether the backup archive has device authentication enabled (`passwd256` present) and ensures `--password` or `SHELLY_PWD` is supplied before restoring (and for unencrypted cross-device restores, verifies that the password matches the backup's stored hash)
2. **Source-to-target compatibility checks**:
   - Queries `/shelly` on the target device and verifies it is a Gen2+ device
   - Ensures hardware model (`manifest.model == target.model`) and firmware application (`manifest.app_name == target.app`) match
   - Ensures target firmware version is not older than the backup's `fw_ver`
3. **Chunked upload & manifest re-verification**:
   - Uploads the archive in base64-encoded chunks via `POST http://<host>/rpc/Sys.UploadBackup` (restarting cleanly from `offset=0` if a transient network error interrupts upload)
   - Re-verifies compatibility and encryption status against the manifest returned by `Sys.UploadBackup` on the final chunk
4. **Restore & automatic reboot verification**:
   - Calls `POST http://<host>/rpc/Sys.RestoreBackup` (supplying `key` when encrypted), which immediately wipes the target filesystem, extracts the backup, and reboots the device
   - Polls `/shelly` and `Sys.GetStatus` with relaxed timeouts until the device finishes rebooting and comes back online running the restored configuration
5. **Cross-device `auth_domain` reconciliation**:
   - When restoring an authenticated backup onto a different physical unit, the restored `passwd256` retains the source device's `id` as its digest `realm` (`auth_domain != id`), which would prevent logging into the target's Web UI
   - `restore-device.py` automatically detects `auth_domain != id` after reboot, calls `POST http://<host>/rpc/Shelly.SetAuth` to re-key `HA1` to the target device's own `id`, and verifies authenticated RPC access against the updated realm

### Usage

Restore an unencrypted or encrypted backup (automatically inferring `<backup_zip>.key` if encrypted):

```bash
python3 restore-device.py 192.168.1.50 output/backup/20261128-083000_192-168-1-50_Living_Room_Plug.zip
```

Restore via `*.local` mDNS hostname with explicit password and verbose progress:

```bash
python3 restore-device.py shellyplugusg4-aabbccddeeff.local \
  output/backup/20261128-083000_192-168-1-50_Living_Room_Plug.zip \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --verbose
```

Tune HTTP and post-restore reboot timeouts:

```bash
python3 restore-device.py 192.168.1.50 \
  output/backup/20261128-083000_192-168-1-50_Living_Room_Plug.zip \
  --timeout 20 \
  --reboot-initial-wait 10 \
  --reboot-poll-interval 3 \
  --reboot-wait-timeout 240 \
  --verbose
```

### Arguments

- positional:
  - `host` (target device IP address or `*.local` mDNS hostname)
  - `backup_zip` (path to the `.zip` backup file; `<backup_zip>.key` is inferred automatically when encrypted)
- optional auth/transport:
  - `--username` (default `admin`)
  - `--password` (falls back to `SHELLY_PWD` if omitted)
  - `--timeout` (default `15.0`)
  - `--connect-timeout` (default: `--timeout`)
  - `--read-timeout` (default: `--timeout`)
  - `--verbose`
- restore/reboot behavior:
  - `--reboot-initial-wait` (default `8.0`)
  - `--reboot-poll-interval` (default `3.0`)
  - `--reboot-wait-timeout` (default `180.0`)
  - `--chunk-size` (default `1024`)

### Runtime behavior notes

- Progress and compatibility checks are written to **stderr**; a confirmation summary (including the restored device name) is printed to **stdout** on success.

---

## Typical workflow

```bash
# Optional: set password once in environment instead of passing --password each time
export SHELLY_PWD='YOUR_PASSWORD'

# 1) discover devices
python3 scan-subnet.py 192.168.1.0/24 devices.csv

# 2) capture status snapshot
python3 get-status.py devices.csv status.csv

# 3) capture WiFi config snapshot
python3 wifi-report.py devices.csv > wifi-report.csv

# 4) capture cloud config/status snapshot
python3 cloud-report.py devices.csv > cloud-report.csv

# 5) disable Matter protocol (optional)
python3 disable-matter.py devices.csv > disable-matter.csv

# 6) standardize time settings (optional)
python3 update-time-settings.py devices.csv \
  --tz America/New_York \
  --lat 40.7128 \
  --lon -74.0060 \
  --sntp-server time.cloudflare.com > time-updates.csv

# 7) back up or restore an individual device (optional)
python3 backup-device.py 192.168.1.40 output/backup --encrypt
# restore later if needed (infers <backup>.zip.key automatically when encrypted)
python3 restore-device.py 192.168.1.40 output/backup/20261128-085753_192-168-1-40_Device_Name.zip

# 8) inspect/update firmware
python3 check-for-update.py devices.csv --verbose
# or apply updates
python3 check-for-update.py devices.csv --apply-update --verbose
```

## Notes

- These scripts use HTTP on your local network to communicate with devices.
- Test update behavior on a small subset first before fleet-wide rollout.

## Troubleshooting

### Authentication failures (`401`, digest errors)

- Confirm credentials are correct (`--username`, `--password`, or `SHELLY_PWD`).
- Verify the device actually has auth enabled (`auth_enabled` column from `scan-subnet.py`).
- Run with `--verbose` to see HTTP status, auth challenge headers, and response snippets.

Example:

```bash
python3 check-for-update.py devices.csv --username admin --password 'YOUR_PASSWORD' --verbose
```

### `ReadTimeout` / slow or flaky devices

Increase timeouts, especially read timeout:

```bash
python3 check-for-update.py devices.csv \
  --timeout 10 \
  --connect-timeout 5 \
  --read-timeout 20 \
  --verbose
```

For `get-status.py`:

```bash
python3 get-status.py devices.csv status.csv --timeout 10 --verbose
```

### Devices not discovered by `scan-subnet.py`

- Check subnet is correct.
- Make sure your host is on the same L2/L3 network segment and routing/firewall rules allow access.
- Try a narrower subnet first to validate connectivity.

Example:

```bash
python3 scan-subnet.py 192.168.1.0/24 devices.csv
```

### Update requested but not confirmed

When `--apply-update` is used, devices reboot. If you see `update-unconfirmed`:

- Increase post-update wait settings:
  - `--update-initial-wait`
  - `--update-poll-interval`
  - `--update-wait-timeout`
- Ensure the device remains reachable at the same IP after reboot.
- Re-run a check-only pass after a few minutes.

Example:

```bash
python3 check-for-update.py devices.csv \
  --username admin \
  --password 'YOUR_PASSWORD' \
  --apply-update \
  --update-initial-wait 20 \
  --update-poll-interval 8 \
  --update-wait-timeout 600 \
  --verbose
```

### Mixed firmware generations

Your fleet can include Gen1 and Gen2+ devices with different behavior. Start with:

1. `scan-subnet.py` to inventory versions
2. `get-status.py --verbose` on a small subset
3. `check-for-update.py` without `--apply-update`
4. then roll out `--apply-update`

### CSV/output handling tips

- `check-for-update.py` writes update results CSV to **stdout** and logs to **stderr**.
- Redirect stdout to file to keep logs visible:

```bash
python3 check-for-update.py devices.csv --username admin --password 'YOUR_PASSWORD' > updates.csv
```
