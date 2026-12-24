# mlab-splunk

Splunk app (`mlab/`) that enriches events with [mlab.sh](https://mlab.sh) (file hashes, URLs, CVEs, public IPs, domains, email addresses, indicators in raw text) and sends alerts to ir.mlab.sh.
Splunk Enterprise 9.4+ / 10.x; works with Enterprise Security (the alert action is an adaptive response).

Full guide, with Splunk basics, search examples and troubleshooting: [docs/GUIDE.md](docs/GUIDE.md).

## Search command

```
... | stats count by file_hash | mlab type=hash | search mlab_verdict=known_malicious
```

| `type` | Default `field` | Adds | mlab quota |
|---|---|---|---|
| `hash` | `file_hash` | `mlab_verdict`, `mlab_family`, `mlab_file_name`, `mlab_trust`, … | none |
| `url` | `url` | `mlab_host`, `mlab_findings`, `mlab_severities` | none |
| `cve` | `cve` | `mlab_cvss_score`, `mlab_epss_score`, `mlab_in_kev`, `mlab_kev_date_added`, … (vuln.mlab.sh) | none |
| `ip` | `src` | `mlab_country_code`, `mlab_as`, `mlab_tor`, `mlab_proxy`, … (public IPs only) | ip |
| `domain` | `query` | `mlab_status`, `mlab_scan_date`, `mlab_score`, `mlab_grade`, `mlab_findings`, `mlab_severities` from the last mlab.sh scan report (v2). Never launches a scan: schedule the domains you watch on mlab.sh (Watchdog). A domain never scanned gets `mlab_status=not_scanned`. | none |
| `email` | `src_user` | `mlab_mailbox_type`, `mlab_is_disposable`, `mlab_is_free_provider`, `mlab_is_role`, `mlab_score`, `mlab_band`, `mlab_spoofability`, `mlab_domain_age_days`, `mlab_findings` | none |
| `ioc` | `_raw` | `mlab_ioc_total`, `mlab_ioc_types`, `mlab_iocs` (multivalue `type:value`, `mvexpand` it), `mlab_truncated` (`POST /scan/ioc`, text up to 1 MB) | none |

Every enriched result also gets `mlab_type` and `mlab_value`. Multivalue fields are skipped: `mvexpand` them first.
The command runs on the search head only, caches results 24h in `$SPLUNK_HOME/var/run/splunk/mlab-cache.db`, and pauses a kind for an hour when it hits its quota (a warning shows in the search).

With an API key, mlab.sh sends `X-RateLimit-Limit` / `X-RateLimit-Remaining` on the calls that spend quota: the command warns once when less than 10% is left, and parks the kind as soon as `Remaining` reaches 0, before the next call would get a 429. A spent quota answered with a 429 (or the 400 "limit reached" of older instances) parks it the same way.

A key mlab.sh refuses (401: unknown, revoked or **expired**, keys expire after 90 days by default) shows one warning and stops the mlab.sh lookups for the rest of that search. Nothing is cached, so the next search works as soon as a new key is stored.
The same goes for a key without the permission a lookup needs (403, the warning names it): `scan.domain` for `type=domain`, `scan.lookup` for the others; `type=cve` needs no key.

## Alerts

Four scheduled searches, **shipped disabled**. Point the macros at your data first (Settings → Advanced search → Search macros):

| Saved search | Macro (default) | Severity |
|---|---|---|
| mlab - Known malicious file | `mlab_hash_events` (`index=* file_hash=*`) | high |
| mlab - Suspicious URL | `mlab_url_events` (`index=* url=*`) | medium |
| mlab - Tor exit node | `mlab_ip_events` (`index=* tag=authentication action=failure src=*`) | low |
| mlab - Known exploited CVE | `mlab_cve_events` (`index=* cve=*`) | critical |

Each one runs every 15 minutes over the last 15 and aggregates by indicator before calling mlab.sh.

## Send to ir.mlab.sh

The **Send to ir.mlab.sh** alert action (`mlab_ir`) creates one ir.mlab.sh alert per result (first 100) via `POST /api/v1/ingest/alert`.

| ir.mlab.sh field | From |
|---|---|
| `title` | result `title` / `rule_name` (ES), else the search name |
| `severity` | result `severity` / `urgency` (ES) if it is info…critical, else the action's severity |
| `external_id` | `event_id` (ES notables) |
| `rule_name` | result `rule_name` (ES), else the search name: links the alert to its detection rule |
| `dedup_key` | `splunk:<search>:<dest or host>[:<mlab_value>]` (repeats collapse into one ir alert; `mlab_iocs` for `type=ioc`; hashed past 255 characters) |
| `description` | search name, every result field, `_raw` |
| `tags` | search name + `mitre_technique_id` |
| `observables` | `src`/`dest`/`dvc` (IP or hostname), `file_hash`, `mlab_value` (`mlab_iocs` for `type=ioc`), `url`, `cve`, `file_path`/`file_name`, `host` |

## Install

Copy `mlab/` to `$SPLUNK_HOME/etc/apps/` (search head) and restart Splunk. Then store the secrets (admin):

```sh
# ir.mlab.sh app token (Settings → API keys in ir.mlab.sh), required by mlab_ir
curl -k -u admin https://localhost:8089/servicesNS/nobody/mlab/storage/passwords -d realm=mlab -d name=ir_token -d password=mlab_app_...
# mlab.sh API key, optional (without it, lookups are anonymous with lower quotas)
curl -k -u admin https://localhost:8089/servicesNS/nobody/mlab/storage/passwords -d realm=mlab -d name=api_key -d password=mlab_...
```

Set the ir.mlab.sh URL in the alert action of each search (or once in `mlab/local/alert_actions.conf`: `[mlab_ir]` `param.base_url = https://ir.example.com`).
Users running `| mlab` without the `list_storage_passwords` capability get anonymous lookups.

## Usage stats

Every request the app makes names it in `User-Agent`: `mlab-splunk/<version>`.

`| mlab type=cve` requests to vuln.mlab.sh also carry basic usage stats in one header, **on by default**. No extra request is made, and the header goes to no other host (not mlab.sh, not ir.mlab.sh):

```
X-Mlab-Client: v=1; iid=5b0c0f0e-6a0e-4c55-9a53-0f3f0c1d2e3f; host=splunk/10.4.6; os=linux; trigger=auto
```

| Field | Value |
|---|---|
| `v` | version of this format |
| `iid` | random id of this installation, made on first use and kept in `mlab/local/mlab.conf` (shared by a search head cluster). Not derived from the machine, a user or an account. Only a user who may write the app's configuration creates it; until then it is left out. |
| `host` | Splunk version |
| `os` | `linux`, `windows` or `darwin` |
| `trigger` | `auto` (scheduled search or alert), `manual` (ad hoc search), left out when unknown |

Never sent in it: server names, Splunk users, search names, events. vuln.mlab.sh also logs the caller's IP address, as for any request.

To turn the stats off, either is enough (no header, no id created; the `User-Agent` stays):

```sh
curl -k -u admin https://localhost:8089/servicesNS/nobody/mlab/configs/conf-mlab/telemetry -d enabled=0
```

or `MLAB_TELEMETRY=0`, on a line of its own, in `$SPLUNK_HOME/etc/splunk-launch.conf` on each search head, then restart Splunk.
To turn them off before the first search, ship `mlab/local/mlab.conf` with `[telemetry]` `enabled = 0`.

## Test

```sh
python3 -m unittest discover -s tests   # unit tests, no network
tests/splunk.sh                          # the app inside a running Splunk container (dev stack by default)
tests/appinspect.sh                      # Splunkbase AppInspect (pip install splunk-appinspect)
dev/package.sh                           # builds dist/mlab-<version>.tgz
```

CI runs all three: unit tests, AppInspect, and `tests/splunk.sh` against Splunk 9.4.18 and 10.4.6.

## Dev stack

Splunk 10.4.6 (app mounted live) + ir.mlab.sh. Needs Docker with ~6 GB RAM and `MLAB_IR_LI=<ir.mlab.sh licence>` in `.env` (optionally `MLAB_API_KEY=mlab_...`).

```sh
dev/setup.sh   # everything up, ir.mlab.sh app token and mlab.sh key stored in Splunk
dev/e2e.sh     # unit tests, | mlab on each kind (hash, cve, url, ip, domain, email, ioc), EICAR over HEC -> saved search -> ir.mlab.sh, dedup, KEV CVE
```

| | URL | Login |
|---|---|---|
| Splunk | http://localhost:8000 | `admin` / `changeme123` |
| ir.mlab.sh | http://localhost:8080 | `admin@localhost` / `adminadmin` |

Python changes are live. After editing `mlab/default/*.conf`, restart Splunk: `docker compose restart splunk`. Settings changed from the UI or REST land in `mlab/local/` (git-ignored).
Tear down: `docker compose down -v`.

## License

MIT, see [LICENSE](LICENSE). `mlab/lib/splunklib` is the [Splunk SDK for Python](https://github.com/splunk/splunk-sdk-python) 2.1.1 (Apache 2.0).
