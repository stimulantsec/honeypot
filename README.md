# Honeypot research platform

Distributed honeypot for spotting emerging threats: sensors record everything inbound, a hub stores it
in Loki/Grafana/Tempo/Mimir, and an analyzer ranks payloads that look like nothing seen before.

```
 internet ──► SENSOR (any Debian/Ubuntu box, N of them)      HUB (one box)
              ├ cowrie     22,23,2222,2323 ┐ gVisor sandbox,  ├ alloy  :4317 OTLP, client cert required  ◄─ only public port
              ├ dionaea    21,445,1433,…   │ no caps, ro fs,  ├ loki / mimir / tempo
              ├ catchall   other TCP, UDP  ┘ egress dropped   ├ grafana (127.0.0.1:3000, use an SSH tunnel)
              ├ suricata   IDS + rolling pcap                 └ analyzer (novelty scoring)
              ├ fetcher    retrieves URLs decoys were told to download
              └ alloy      ships logs + host metrics ──mTLS──►
```

## Use

```sh
./hpctl ca-init hub.example.com:4317        # once: private CA, hub cert, Grafana password (hub/.env)
scp -r hub user@hub:honeypot-hub && ssh user@hub 'cd honeypot-hub && docker compose up -d'
./hpctl deploy s1 root@203.0.113.10         # per sensor: cert, Docker, gVisor, firewall, decoys
./hpctl deploy --all                        # push config changes to every sensor in ./inventory
./hpctl status                              # events per sensor (run on the hub, or LOKI=http://tunnel)
./hpctl samples s1 > samples.tar            # everything dropped on a sensor
./hpctl collect /path/to/store              # all sensors' captured files into one store by sha256, with catalogue.tsv
./hpctl pcap s1 > pcap.tar                  # its rolling packet capture (2 GB ring)
./hpctl ssh s1 'sudo docker ps'
```

`deploy` assumes a **dedicated** box with passwordless sudo. It rewrites `/etc/docker/daemon.json`, moves
sshd to port 64295 (`MGMT_PORT`) and allows that port only from the address you deployed from
(`ADMIN_CIDR=1.2.3.0/24` to override — set it if your IP changes, or you lock yourself out).
`KEEP_SSH=1` leaves sshd alone. `REQUIRE_GVISOR=1` fails instead of falling back to runc.
`CATCHALL_PORTS=1-10000,37215` limits the catch-all to those TCP ports (others refuse); under gVisor each
listening port costs about 6 KB, so all 65,535 is roughly 400 MB and `1-10000` roughly 80 MB.

The CA key stays in `./pki` on the operator machine. A stolen sensor cert can only push data; there is no
revocation list, so to revoke one: new `pki/`, `ca-init`, redeploy.

## Prebuilt custom images

The analyzer, catchall, and fetcher use prebuilt images from GHCR; third-party images are unchanged. Both
Compose projects default to tag `0.3.8`. Set `HONEYPOT_IMAGE_TAG` to select another tag, or
`HONEYPOT_IMAGE_REGISTRY` to select a different registry/namespace.

| Component | Repository |
|---|---|
| Hub analyzer | `ghcr.io/stimulantsec/honeypot-analyzer` |
| Sensor catchall | `ghcr.io/stimulantsec/honeypot-catchall` |
| Sensor fetcher | `ghcr.io/stimulantsec/honeypot-fetcher` |

```sh
./build-images.sh 0.3.8         # build the current architecture and load it into Docker
PUSH=1 ./build-images.sh 0.1.1  # build linux/amd64 + linux/arm64 and push
```

`PLATFORMS` overrides the publish architectures. Publishing requires `docker login ghcr.io` with an identity
that has package write access. Deployed Docker hosts also need pull access: a public package or registry
credentials.

## Alerts on another Grafana

The hub's Grafana loads its alert rules from `hub/grafana/provisioning/alerting/rules.yaml`. Importing the
dashboard elsewhere doesn't bring them along. Push them with a service-account token (Admin role):

```sh
GRAFANA_URL=https://grafana.example GRAFANA_TOKEN=glsa_... hub/push-rules.sh
```

The target needs datasources with UIDs `loki` and `mimir`. Either way, alerts are only delivered once you add a contact point.

## What is recorded

| Source | Data |
|---|---|
| suricata | flows, HTTP, DNS, TLS (JA3/JA4), SSH, SMB, files seen, ET Open alerts with payload; full pcap ring |
| cowrie | credentials, commands, TTY logs, client fingerprints, uploads (SFTP/scp/redirects) |
| dionaea | FTP/SMB/MSSQL/MySQL/MQTT/SIP sessions, credentials, binaries pushed over SMB etc. |
| catchall | every connection to any other TCP port: first 64 KB (TLS decrypted), sha256; streams over 64 KB saved whole (32 MB each, 5 GB budget). Canned replies draw out the next stage: greetings on SMTP/POP3/IMAP/VNC, `+OK` on Redis, JSON stubs for the Docker API, Elasticsearch, YARN, kubelet and Jupyter. UDP datagrams to 53, 123, 161, 389, 1900 and 11211 are recorded (`proto: udp`) and never answered |
| fetcher | URLs from `wget`/`curl`/… commands sent to decoys, downloaded from the sensor and stored by sha256 (`{honeypot="malware"}`). A fetched shell script is read, not run, for the downloads it names (the binaries), which are fetched too: `source: "script"`, `parent: <script sha256>` |
| egress alarm | any connection a decoy tries to start (all blocked) — `HONEYPOT EGRESS ATTEMPT`. Logged, not alerted on: cowrie attempts the download itself whenever a bot runs `wget` in it |

Nothing stored is ever executed. The fetcher only talks to public addresses, pins the address it checked,
caps size, and is rate-limited (3/h per host, 60/h total) so it cannot be aimed at third parties.
Remove the `fetcher` service from `sensor/compose.yaml` if your network policy forbids contacting attacker hosts.

## Novelty detection

`hub/analyzer/analyzer.py`, every 5 min: payload → template (volatile tokens masked, routine HTTP headers dropped)
→ similarity to every template seen before + exploit-primitive flags + IsolationForest on shape features.
Payloads matched by a vulnerability-specific IDS signature are treated as known. What is left above the
threshold goes to `{job="novelty"}` in Loki, ranked; the score rises when the same payload shows up on
several sensors or sources within an hour, or the sensor also saw a decoy try to connect out.
Each attacker session is also written to Tempo as a trace. A pass covers at most an hour of events, so after an outage
it catches up about an hour every 5 min; the `Analyzer stalled` rule fires when no pass has finished for 30 min.

Novelty alone does not alert: any scanner gets it for free with a random token. A candidate is pushed with
`alert="true"`, which is what the Grafana rule fires on, only if it also carries an exploit-primitive flag or was seen
on 2+ sensors or from 3+ sources (`reasons` in the candidate). Decoy egress raises the score only.
Everything else stays in the `{job="novelty"}` queue for the dashboard.

These are **candidates for a human to triage**, not confirmed zero-days. For the first `LEARN_HOURS` (24) it
only learns. Tune with `NOVELTY_THRESHOLD`.

## LLM labelling

Off by default. Put `OPENROUTER_API_KEY=<key>` in `hub/.env` and the analyzer asks a model (`LLM_MODEL`, default
`anthropic/claude-sonnet-5.5`, via [OpenRouter](https://openrouter.ai)) to label each candidate: a one-sentence `summary`
and a `verdict` of `scanner`, `commodity`, `interesting` or `unknown`. The dashboard table hides the first two unless
they alerted; `interesting` adds the alert reason `llm`. A `scanner` or `commodity` verdict cancels the alert, whatever its
reasons. The model reads attacker-written text, so a payload worded to look commodity can avoid the alert; it stays in
the queue. Safety filters decline the most attack-like payloads: those are retried on `LLM_FALLBACK`
(default `anthropic/claude-haiku-5.5`) and marked `declined` if that refuses too. A malformed answer leaves the
candidate unlabelled.

This sends captured payloads (first 1500 bytes, IPv4 addresses masked) to OpenRouter and the model's provider, with
ports, flags, IDS signature names and counts; no source IPs or sensor names. At most `LLM_MAX_PER_PASS` (50) candidates per pass.

## AbuseIPDB reporting

Off by default. Put `ABUSEIPDB_KEY=<key>` in `hub/.env` and the analyzer reports each source IP that logged in
to or ran commands on cowrie, or sent a payload to the catch-all, to [AbuseIPDB](https://www.abuseipdb.com):
at most once per IP per 24 h and `ABUSEIPDB_DAILY_MAX` (1000, the free plan's limit) reports a day. Bare port
scans are not reported. What leaves the hub is the IP, category numbers and a summary such as
`Honeypot: 14 login attempts; payload to tcp/8080 (shell)`, never payloads, credentials or sensor names.

Set `ABUSEIPDB_EXCLUDE=<cidr>,<cidr>` to the addresses you scan from yourself (e.g. where `test/simulate.sh`
runs), or you will report them. Private addresses are always skipped.

## Tests

```sh
(cd sensor/catchall && python3 test_catchall.py)
(cd sensor/fetcher  && python3 test_fetcher.py)
(cd hub/analyzer    && uv run --with scikit-learn==1.6.1 python3 test_analyzer.py)
test/simulate.sh baseline <sensor-ip>...   # scanner noise
test/simulate.sh attack   <sensor-ip>...   # known + invented exploits, shell session, drops
```

## Known limits

- Passive-mode FTP uploads to dionaea fail: the data port lands on the catch-all. Logins and commands are still logged.
- UDP: only dionaea's ports answer; Suricata still records all UDP.
- Country-level GeoIP only (no city/ASN), no hub HA, single-disk storage (see `shortcut:` comments for upgrade points).
- gVisor comes from its apt repo, so sensors must be Debian/Ubuntu to get the sandbox.
- `cowrie`/`suricata` images track `latest`; LGTM images are pinned to early-2025 versions.

IP geolocation by [DB-IP.com](https://db-ip.com) (country lite database, CC BY 4.0), downloaded by `hpctl deploy` into `sensor/geoip/`.
