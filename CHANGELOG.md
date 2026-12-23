# Release Notes

Every release of the Deevnet API, newest first. Versions are `MAJOR.MINOR.PATCH`; until 1.0 a
minor release may change behavior or configuration, and the notes say so under **Upgrading**.

One tag covers everything this repository builds: the API, the two writers
(`deevnet-broker-account`, `deevnet-log-user`) and `tenant2backend` (`deevnet-kit` before 0.28.0).

## Unreleased

## 0.34.0 (2026-12-23)

### Fixed

- **A tenant's network is created on a Proxmox VE 9 node that has never carried it.** PVE 9.3
  answers a read of an absent SDN zone, VNet or VNet's subnets with 400 "could not find", not the
  500 "does not exist" PVE 8.4 gave, and the API took that for a failure: every tenant create, and
  every reconcile onto a new node, failed at the `network` step (found moving the tenants to a new
  hypervisor, CHG-0129). Any other 400 is still an error.

## 0.33.0 (2026-12-21)

### Changed

- **`tenant2backend cert install` says which way a certificate is wrong.** A certificate missing
  some of the six names was refused as one that "does not verify against the root", which reads as
  the wrong CA. It now says which names it lacks, and that a certificate must name every service,
  turned on or off; a chain that does not verify still says so, naming the root file. Seen on the
  EdS Pi on 2026-12-13, signed without `metrics`, `ntfy` and `s3`.
- **`tenant2backend account add` states its rules in its help:** the name and patterns are given
  without the tenant's prefix, the name is 20 characters at most, one pattern is required, and an
  existing account is replaced by `account rm` and then `add`.
- **A command run without `sudo` says to use it**, instead of stopping at "open
  /etc/backend/kit.json: permission denied".

## 0.32.0 (2026-12-08)

### Changed

- **`tenant2backend selftest` skips the checks of a service the owner turned off.** Each check
  names the units it needs; when any is disabled or masked, as on a small Pi or a card whose own
  app holds ntfy's port, the check shows `off` and neither passes nor fails. Before, only the
  "service is running" lines did this, and the TLS, metrics, Grafana, Alertmanager and ntfy checks
  still failed. `status` says how many checks were off at the last run.
- **A new certificate, or a move to Deevnet's, no longer restarts a service the owner turned off.**
  `tenant2backend cert install` and the Deevnet switch restarted ntfy and Grafana by name, which
  started a disabled one again and failed on a masked one.

## 0.31.0 (2026-12-01)

### Added

- **Each tenant's ingest user on the log store can carry a concurrency cap** (ADR-0022 §6).
  `deevnet-log-user` renders vmauth's `max_concurrent_requests` on every `ingest-<tenant>` user
  when the base file sets `ingest_max_concurrent_requests`. A request over the cap waits up to
  vmauth's `-maxQueueDuration` and is then answered `429`, so one tenant shipping hard is slowed
  and the others are not. Readers, the operator and the bridge are not capped.

### Upgrading

- **`ingest_max_concurrent_requests` is a new, optional field in the log store's base file.**
  Absent or `0`, no cap is rendered, as before. The writer reads the base file strictly, so deploy
  this writer before a base file that sets the field: an older one refuses it and renders nothing.

## 0.30.0 (2026-11-27)

### Changed

- **A new workload's hardware is read back and checked before its first start** (ADR-0046). After
  putting a clone on the profile the API reads its configuration again; if the controller or any of
  the profile's options on its boot disk is not what was set, the workload is not started and the
  error names each difference.

## 0.29.0 (2026-11-27)

### Changed

- **A new workload is put on the site's VM hardware profile before its first start** (ADR-0046,
  INC-0006). After the clone the API sets the disk controller and the options of the disk it
  boots from, keeping the drive's volume and size, so a workload no longer inherits whatever the
  template had (LSI, for templates built before the profile). An existing workload's hardware is
  never changed: on a running VM the change would wait for some later restart, and moving one is
  the operator's change.

### Upgrading

- **Two new required variables:** `DEEVNET_TENANT_SCSIHW` (e.g. `virtio-scsi-single`) and
  `DEEVNET_TENANT_DISK_OPTIONS` (e.g. `iothread=1,discard=on,cache=none`). The `deevnet_api` role
  sets them from inventory's `deevnet_vm_profile`. Without them the API refuses to serve tenants.

## 0.28.1 (2026-11-23)

### Fixed

- **`GET /v1/fabric/egress` answers while OpenBao is sealed** (INC-0007). After a start with
  OpenBao sealed, which is every start outside a work session, every `/v1` route answered 503
  until OpenBao opened, the exit node's egress agent's list among them, though it needs no secret.
  The list is now read from the registry alone and served outside that gate; everything else
  under `/v1` still waits for OpenBao. While it is sealed, a tenant's token on this route is
  answered 401, not 403.

## 0.28.0 (2026-11-19)

### Changed

- **`deevnet-kit` is renamed `tenant2backend`** (ADR-0045, CHG-0078): the take-home backend's tool
  carries a name that is its owner's, not Deevnet's. Its files take the noun `backend`:
  `/etc/backend`, `/var/lib/backend`, `/opt/backend`, `/etc/mosquitto/backend`, the `backend-*`
  units it names, the `backend` group, `backend.txt` (on the card, and `/etc/backend/backend.txt`
  from `setup`), `backend-ca.pem`, the sshd drop-in `backend.conf` and the CA's name. The app
  contract keeps Deevnet's names: `DEEVNET_TENANT`, `X-Deevnet-Partition`, the data source UIDs.
- `make stage-pi` and `stage-vm` stage it under `binaries/tenant2backend/`.

### Upgrading

- **Only new images get the name**: a backend flashed earlier keeps `deevnet-kit`. On the new
  images, `deevnet-kit` is a link to `tenant2backend` for one release; called by that name it says
  the new one on stderr. A card's `deevnet-kit.txt` is still read when `backend.txt` holds no
  setting. Both go in the next release.
- `backend` and `tenant2backend` are refused as the owner's login name, as `deevnet-kit` is.

## 0.27.0 (2026-11-17)

### Added

- **`deevnet-kit setup`: a take-home virtual machine's first boot, on the console** (CHG-0074). A
  VM has no boot partition to edit, so setup asks once for what a Pi's owner writes on the card:
  the tenant, its index and the host name, which it writes to `/etc/deevnet-kit/deevnet-kit.txt`
  for `init` to read, and the owner's login (in `sudo`), with a password and optionally an SSH key.
  With a key, SSH takes keys only.
- **`make stage-vm`** stages `deevnet-kit` and `deevnet-log-user` for linux/amd64, for the image
  factory's take-home VM image.

## 0.26.0 (2026-11-15)

### Added

- **`deevnet-kit`: metrics and alerting on the take-home Pi** (CHG-0072), as on Deevnet (CHG-0070,
  CHG-0071).
  - The writer's base file names the Pi's metrics store (`metrics_insert`, `metrics_select` on
    loopback), so `deevnet-log-user` renders the same per-tenant metrics routes it renders on
    Deevnet. `kit.env` gains `METRICS_ENDPOINT`, and Grafana gains the `deevnet-metrics-workloads`
    data source.
  - `alerts import FILE|-` takes the tenant's rule groups as its Terraform exports them
    (`terraform output -json alert_rules`), and sends `deevnet-log-user` the API's own `alerts`
    request: the same checks, the same vmalert dry run, the same rendering. Also `alerts list`,
    `alerts clear`, `alerts sync` (each boot, which also makes the phone's login) and `notify`,
    the phone's ntfy settings.
  - `init` makes the phone's ntfy login and Alertmanager's publisher password. `kit.env` gains
    `NOTIFY_URL`, `NOTIFY_USERNAME` and `NOTIFY_PASSWORD`, the names tdemo's `kit_env` uses.
  - The card's TLS names gain `metrics` and `ntfy`; a certificate change rewrites ntfy's URL and
    restarts it.
  - `selftest` checks the metrics path, another tenant's partition refused, Alertmanager, the
    phone's login (reads its topics, publishes nowhere) and each loaded group's evaluation.
    `status` and `selftest` report a unit the owner disabled as off, not failed.

- **`deevnet-kit`: buckets on the take-home Pi** (CHG-0073), as on Deevnet (CHG-0069), on silo.
  `bucket add NAME --quota-gb N` (with `--versioning`, `--expire-days`,
  `--noncurrent-expire-days`, `--public-read`) makes `<tenant>-NAME` and its default write key;
  `bucket key add BUCKET KEY --access read|write`; `list` and `rm` for both. They drive
  `internal/backend/minio` with the rules of `internal/tenant`, which now exports
  `ValidateBucket`, `ValidBucketAccess` and `NewBucketCredentials` for it. `--key-file` adopts a
  key from the tenant's Terraform, so an app's settings carry over. The quotas must fit the card.
  The first bucket mints silo's root login and starts it. `kit.env` gains `S3_ENDPOINT` and
  `S3_CA_FILE`; `env` and `export` take `--bucket NAME[:KEY]` for a key's `BUCKET_*` lines. The
  card's TLS names gain `s3`.

### Upgrading

- **A Deevnet Pi needs a certificate naming `metrics`, `ntfy` and `s3` too.** Request it with
  `names = ["logs", "grafana", "metrics", "ntfy", "s3"]`; until then `status` warns, and those
  services fail to verify by name.
- The kit needs an image with the metrics store, vmalert, Alertmanager and ntfy, the `alerting`
  block in `/etc/deevnet/log-user.json`, and, for buckets, silo and its unit.

## 0.25.0 (2026-11-15)

### Added

- **Tenant alerting** (ADR-0023 step B, CHG-0071), an optional service. Where the site sets
  `DEEVNET_NOTIFY_ENDPOINT`, a tenant declares alert rule groups over its metrics or its logs, and
  each group's alerts reach its ntfy topic `<tenant>-<topic>`.
  - `PUT`, `GET` and `DELETE /v1/tenants/{name}/alert-rule-groups/{group}`, and `GET` of the list.
    A group is written to the observability store, where vmalert dry-runs it, before it is
    recorded: a rule vmalert won't load is a `400` naming the group, the rule and the parse error.
  - Refused with `400`: a rule label `tenant`, `deevnet_topic` or `alertname` (vmalert lets a
    rule's labels beat its `-external.label`, and Alertmanager routes on the first two), a name
    starting `__`, a `devices` partition on a metrics group, an interval outside 30s to 1h, and
    more than 50 rules a group, 20 groups or 200 rules a tenant.
  - The tenant view gains a `notify` block: `endpoint`, `username`, `topic_prefix`, and the
    `password` on create, restore and reconcile, like the dashboard password. A new `alerting`
    step mints it and writes the tenant's whole alerting state; reconcile rewrites it into a
    rebuilt store.
  - `deevnet-log-user` gains an `alerts` operation and an optional `alerting` block in its config.
    From every tenant's state it renders each tenant's vmalert directory (rules, read token,
    port), Alertmanager's routes, reloaded over loopback, and ntfy's declared users, which keep
    only a bcrypt hash. It touches `changed_file` for a root path unit on the host to start,
    reload or stop each tenant's vmalert and restart ntfy. A delete takes the tenant's alerting
    with its users.

### Upgrading

- Migration `0016` adds `tenants.notify_password` and `tenant_alert_rule_groups`.
- Deploy `deevnet-log-user` before setting `DEEVNET_NOTIFY_ENDPOINT`: an old writer refuses the
  `alerts` operation. Its `alerting` config block is optional; without it the writer renders and
  purges exactly as before, and refuses an `alerts` request.
- `DEEVNET_NOTIFY_ENDPOINT` is optional. Unset, the API behaves as 0.24.0.

## 0.24.0 (2026-11-14)

### Changed

- **Tenant metrics** (ADR-0023 step A, CHG-0070), an optional service. Where the site sets
  `DEEVNET_METRICS_ENDPOINT`, a tenant writes and reads Prometheus metrics with the log tokens it
  already holds, and the tenant view's `log` block carries `metrics_endpoint`.
  - `deevnet-log-user` renders each tenant's metrics routes when its base file names
    `metrics_insert` and `metrics_select`: the ingest token gets `/api/v1/write` and
    `/api/v1/import/prometheus` into `(index, 0)`; the read token gets the Prometheus query paths
    over `(index, 0)` and `(index, 1)`, selected with `X-Deevnet-Partition` as for the logs. The
    paths are a fixed list, so no route can name the store's multitenant or delete endpoints.
  - Each Grafana organization gains `deevnet-metrics-workloads`, a built-in Prometheus data source
    with the tenant's read token. A removal deletes it wherever it exists.
  - A purge also deletes the tenant's metrics, when the writer's config names
    `metrics_delete_url` and `metrics_delete_key_file`.

### Upgrading

- Deploy `deevnet-log-user` before adding `metrics_insert`/`metrics_select` to its base file, or
  `metrics_delete_url`/`metrics_delete_key_file` to its config: the old writer refuses fields it
  doesn't know. Without them it renders and purges exactly as before.
- `DEEVNET_METRICS_ENDPOINT` is optional. Unset, the API behaves as 0.23.0.

### Documentation

- Tenant buckets: only a single-part upload larger than a quota is refused at once; a multipart
  upload is counted after it completes (found in CHG-0069's verification).

## 0.23.0 (2026-11-14)

### Changed

- **Tenant buckets** (ADR-0026 §3, CHG-0069), an optional service. A tenant's bucket is
  `<tenant>-<name>` in the site's bucket store, with a hard quota, optional versioning, lifecycle
  expiry of current objects and noncurrent versions, and optional anonymous read of its objects
  (never listing).
  - `POST /v1/tenants/{name}/buckets` creates a bucket and its `default` key, with `write` access,
    and returns the key's `secret_key` once. `GET` lists and reads buckets; `PUT` changes quota,
    versioning, lifecycle and anonymous read; `DELETE` refuses a bucket holding any object version
    with `409` unless `force=true`, which empties it first.
  - `POST /v1/tenants/{name}/buckets/{bucket}/keys` adds a `read` or `write` key, returning its
    `secret_key` once; `GET` lists and reads keys without it; `DELETE` revokes one, `default`
    included. Each key is a store user whose policy reaches its one bucket and nothing else.
  - **Quotas are admitted, never overcommitted:** a create, or a quota increase, that would take the
    sum of every tenant's quotas past the store's capacity is refused with `409`, naming what is
    left.
  - A new `buckets` step of reconcile makes every bucket and key again in a rebuilt store, and
    deleting a tenant removes its buckets with everything in them, and their keys.
  - The routes answer `503` on an API with no bucket store configured.

### Upgrading

- Migration `0015_tenant_buckets.sql` runs on start. A key's secret is sealed with Transit, and the
  Transit reseal covers it.
- The service is off unless `BUCKET_STORE_ENDPOINT` is set (the store's `host[:port]`, reached over
  TLS). With it, `BUCKET_STORE_PUBLIC_ENDPOINT` (what tenants are told) and
  `BUCKET_STORE_CAPACITY_GB` (what all quotas may add up to) are required, and so is
  `MINIO_ADMIN_CACERT`, which verifies it. The API uses the state store's admin credential pair on
  the bucket store, and that user needs the user, canned-policy and bucket-quota admin actions there,
  and the S3 actions to make, configure, empty and delete any bucket: see Configuration.

## 0.22.5 (2026-11-14)

### Fixed

- **A restore no longer undoes a state-secret reissue.** A reissue changes the store and the
  tenant's `.backend.env` but not the copy in its Terraform state, and a restore sent that old copy
  back and won, locking the tenant out of its state again. A restore over the registry now keeps a
  secret reissued since the tenant last supplied one, and returns it under `state.secret_key` so the
  tenant's state takes it up; provider 0.10.2 accepts it. Once a restore supplies the reissued
  secret, supplied secrets win again, and a restore after a lost registry is unchanged.

### Upgrading

- Migration `0014` adds `tenants.state_secret_reissued`, applied at startup. Secrets reissued
  before it are not marked.

## 0.22.4 (2026-11-14)

### Fixed

- **A restore over a registered tenant no longer rotates its log tokens and dashboard password.** It
  replaced the tenant's whole set of stored secrets with the three it supplies, so the log and
  dashboard steps then minted new ones: a workload shipping logs with the old token was refused
  until its `kit.env` was pushed again. A restore now replaces only the TSIG secret, state secret
  and API token.

## 0.22.3 (2026-11-14)

### Fixed

- **A restore over a registered tenant returns its log tokens**, as a reconcile does. A tenant
  created before the log store had no other way to receive them through its own Terraform.

## 0.22.2 (2026-11-14)

### Fixed

- **A tenant whose name was deleted once and admitted again can be restored over its registry.**
  The deleted-name list refused every restore for the name, including the live tenant's own current
  token, so a tenant re-admitted under a deleted name could never be reconciled from its state (found
  on `tdemo`). A token whose hash is the registered tenant's own is now accepted; any other token for
  a deleted name is refused as before.

## 0.22.1 (2026-11-14)

### Changed

- **A reader can be bound to the tenant fabric's exit node** instead of its workload's address
  (CHG-0067). Where the fabric source-NATs traffic leaving it, OpenBao sees one address for every
  workload, so a binding to the workload's own could never match: every login from the workload was
  refused. Bound to the exit node, a reader's credential works only from inside the fabric.

### Upgrading

- New, optional: `DEEVNET_TENANT_SECRETS_SOURCE_CIDRS`, comma-separated CIDRs. Set it at a site
  whose tenant fabric source-NATs (mobile: `10.20.50.22/32`); readers issued before it still name
  the workload's address, and the next apply of each `deevnet_secret_reader` (or a `PUT`) rebinds
  it.

## 0.22.0 (2026-11-14)

### Changed

- **Tenant secrets** (ADR-0021, CHG-0067), an optional service. Each tenant gets a namespace,
  `<parent>/<name>`, in the site's OpenBao, with a KV v2 mount `secrets` and an AppRole mount
  `approle`, made by a new `secrets` step of create and reconcile and deleted first when the tenant
  is deleted.
  - `PUT /v1/tenants/{name}/secrets/{path}` writes a value; `GET` reports its path and the tenant's
    version, never the value, and is `404` when OpenBao no longer holds it; `DELETE` deletes every
    version.
  - `PUT /v1/tenants/{name}/secret-readers/{reader}` gives one workload read on named paths, as an
    AppRole bound to the workload's address, and returns its role ID and a new secret ID; `GET`
    returns it without the secret ID; `DELETE` deletes the AppRole and its policy.
  - Deleting a workload revokes its readers.
  - The routes answer `501` at a site that does not offer the service, and `503` while OpenBao is
    sealed or unreachable.

### Upgrading

- Migration `0013_tenant_secrets.sql` runs on start: paths, versions and readers, never a value.
- The service is off unless `DEEVNET_TENANT_SECRETS_NAMESPACE` is set (the parent namespace, for
  example `tenants`). With it, `OPENBAO_ADDR` and `DEEVNET_TENANT_SECRETS_ADDR` (the address
  workloads log in at) are required. The parent namespace must exist, and the API's OpenBao policy
  must grant namespace administration below it: see Configuration.

## 0.21.0 (2026-11-12)

### Changed

- **Deleting a tenant deletes its log lines** (CHG-0065): every line in its three partitions
  `(index, 0..2)`, after its log users are removed and before the index is freed. The tenant created
  next with that index used to find the previous tenant's lines there until the retention ran out.
  The writer does it with a new `purge` operation, through VictoriaLogs' delete API on the store's
  own loopback listener, and waits for the store to finish. It refuses while any tenant's users
  still name the index. vmauth still routes only `/select` and `/insert`, so no tenant or operator
  token reaches the delete API.

### Upgrading

- In this order: the `deevnet.mgmt` `victorialogs` role that starts VictoriaLogs with
  `-delete.enable` and gives `deevnet-log-user` 0.21.0 a `store_url`, then this API. An older
  writer refuses `purge` as an unknown operation, and a tenant delete then stops at the
  `log-store` step with a 502; a second delete resumes it once the writer is updated.
- `DEEVNET_LOG_PURGE_TIMEOUT` (default `150s`) bounds the purge from the API's side. Keep it longer
  than the writer's `purge_timeout_seconds` (default 120).

## 0.20.2 (2026-11-12)

### Changed

- **A deleted tenant's name refuses every token for it** (CHG-0065), not only the token its row
  held. A tenant token whose name is not registered but was deleted is answered `401`, and an
  operator restore carrying one is `400`; the name comes back only through admission, which issues
  a new token. This covers tenants deleted before 0.20.0, whose token hashes were never kept.

### Upgrading

- Migration `0012_deleted_names.sql` seeds the deleted names from the audit log's `delete`
  entries, so every tenant ever deleted is covered from the first start. A deleted tenant that was
  admitted again is unaffected: while a name is registered, its row's token hash decides.

## 0.20.1 (2026-11-12)

### Fixed

- A tenant delete failed at the `dashboards` step (502) when the tenant had made a folder: the
  folder delete asked Grafana to force-delete alert rules, which a Grafana with alerting off, as
  the site runs it, refuses even to the server admin (403). Folders are now deleted plainly. The
  integration tests' Grafana now runs with alerting off too, which is how this was missed.

## 0.20.0 (2026-11-12)

### Changed

- **Deleting a tenant revokes its API token** (CHG-0065). Until now a deleted tenant's token still
  verified by its MAC and, with no registry row to compare against, was taken for a tenant restoring
  itself after a lost registry, so it could create the name again. The delete now records the
  token's hash in `revoked_tenant_tokens` in the same transaction that removes the row, and a
  revoked token is answered `401`, or `400` when an operator's restore carries it. A tenant admitted
  again under the name gets a new token. A restore after a genuinely lost registry is unchanged;
  the table is lost with it, so a token deleted before that loss would be accepted again.
- **Deleting a tenant deletes its Terraform state** (CHG-0065): every version and delete marker
  under `tenants/<name>/` in the state bucket, after the tenant's state-store user is removed. It
  used to stay in the bucket until the operator ran `make purge-tenant-state`. The purge refuses
  any prefix that is not a tenant's.
- **Deleting a tenant empties its Grafana organization** (CHG-0065): folders (with their alert
  rules), dashboards, library panels, snapshots and annotations go before the organization is
  renamed `deleted-<name>-<id>`. The renamed organization used to keep whatever the tenant had
  saved.

### Upgrading

- Migration `0011_revoked_tokens.sql` runs on start. A tenant deleted before this release left no
  hash behind, so this does not cover its token: the token can still create its name. The
  audit log's `delete` entries name those tenants.
- The API's MinIO user needs `s3:ListBucket` and `s3:ListBucketVersions` on the state bucket for
  prefix `tenants/*`, and `s3:DeleteObject` and `s3:DeleteObjectVersion` on `tenants/*`. Apply the
  `deevnet.mgmt` minio role that grants them **before** deploying this release; without them a
  tenant delete stops at the `state` step with a 502, and a second delete resumes it once the
  policy is in place.

## 0.19.0 (2026-11-09)

### Added

- `POST /v1/tenants/{name}/state-secret`, operator only, reissues a tenant's state-store secret
  (CHG-0060, 2026-10 review T2). It mints a new secret, records it, sets it on the store and
  returns it; the old one stops working. It is the way back in for a tenant that has lost the keys
  to its own state. The stored secret is still never returned. The tenant's Terraform state keeps
  the old secret, and a restore from that state would put it back, so a tenant given a new secret
  must not restore from its old state.

## 0.18.0 (2026-11-08)

### Added

- **A PKI of your own** (`deevnet-kit pki`, CHG-0056, ADR-0041 §3 and §4), the starter kit for
  leaving Deevnet. It runs the ceremony tools from `deevnet.mgmt` (`deevnet-pki-owner.sh`), which
  the image must carry at `/usr/local/sbin`.
  - `pki init --org ORG [--domain D]...` makes the owner's root on an encrypted USB stick and an
    issuing CA on the Pi. Nothing served changes. Until the switch, `export` and `env` hand out
    `trust-bundle.pem`, the root trusted now and the owner's, for every device and computer.
  - `pki switch` reissues the Pi's certificate from the owner's CA and moves every service onto
    the owner's root. It keeps the root it replaced as `previous-root.pem`. An extra name the
    owner's CA can't sign is left out and listed.
  - **On a Deevnet Pi, the tenant's names survive the switch.** `pki init` also permits the owner's
    CA `<tenant>.deevnet.net`, and `pki switch` keeps `mqtt`, `logs` and `grafana` under it, with
    their loopback mapping. A device that verified `mqtt.<tenant>.deevnet.net` verifies the same
    name afterwards, so only its trusted root changes. A new card for such a Pi takes
    `pki issuing --domain <tenant>.deevnet.net`.
  - `pki enroll DEVICE --out DIR [--csr FILE]` issues a device's certificate.
  - `pki issuing` makes a new card's issuing CA from the root on the stick, and says the next step is
    `pki switch`: the card's devices already trust that root.
  - Once on the owner's root, `regen-certs` renews from the owner's CA on the Pi alone.
  - The server certificate names `<host>.local`, `localhost`, loopback, the Pi's private
    addresses, and extra names under `.local` or the owner's domains. The bare host name is left
    out, because no name constraint covers a single label.

## 0.17.0 (2026-11-07)

### Added

- `OPENBAO_TENANT_SERVICE_CEL=true` signs tenants' server certificates through the Tenant Service
  CA's CEL role (`cel/sign/<role>`; tested on OpenBao 2.6.2) rather than its classic role. The CEL
  role, which Ansible writes, refuses a reserved tenant label, a request naming two tenants and a
  name of any other shape itself, so the secret store holds the line the API's checks hold
  (ADR-0040 §3, CHG-0059).

### Upgrading

- Off by default. Write the CEL role and grant the API `cel/sign/<role>` before turning it on.

## 0.16.0 (2026-11-07)

### Added

- `deevnet-kit cert install` takes a renewal for the key a Deevnet Pi already serves: what
  `deevnet_certificate` issues for the same key once sixty days remain. It must chain to the root
  the Pi already trusts and name `mqtt`, `logs` and `grafana`; the key is kept, and a pending
  request stays pending. `cert request` and a new key remain the other way to renew (#43).

### Changed

- The refusal of a reserved tenant name reads "it is a site, a global alias or a name the platform
  keeps": `mqtt` is a site broker's name, and there is no bus name. Only the message changed; the
  list is the same. The API needs no redeploy for the rest of this release.
- The repository is licensed Apache-2.0.

### Fixed

- `deevnet-kit cert install` reruns the dashboards step after its restarts, so Grafana's log data
  sources name `logs.<tenant>.deevnet.net` rather than `localhost`, which the certificate does not
  hold (#41).
- `deevnet-kit status` and `selftest` no longer warn on a Deevnet Pi that the certificate names
  none of its addresses, and suggest `regen-certs`, which refuses there. They warn instead when it
  is missing a name the Pi's services dial (#42).

## 0.15.0 (2026-10-25)

### Added

- `sites` on a certificate request: the sites to name it at, among `DEEVNET_CERTIFICATE_SITES`.
  Empty means this site alone.
- **A Deevnet Pi** (`deevnet-kit`, CHG-0056, ADR-0041 §2). `deevnet-kit cert request` makes a new
  key on the Pi and a signing request for the Tenant Service CA; `deevnet-kit cert install
  FULLCHAIN ROOT` installs what comes back, after checking it is for that key, chains to the root
  given, and names `mqtt`, `logs` and `grafana` under `<tenant>.deevnet.net`. From then on the
  Pi's own services dial those names, mapped to loopback in `/etc/hosts`, and trust the Deevnet
  Root; `kit.env` and `export` hand an app the names and `deevnet-root-ca.pem`. The card's own CA
  is kept as `tls/card-ca.pem`.

### Changed

- **A tenant's certificate names its service without a site, and its sites beside it**
  (CHG-0054, ADR-0040). The common name and first name is `<certificate>.<tenant>.deevnet.net`,
  then each further label the same way, then each label at each site, as
  `<label>.<tenant>.<site>.deevnet.net`. A certificate asked for again is reissued with the new
  names.
- **Tenant names that are sites, the bus name or a global alias are refused** at create and
  admission: `home`, `mobile`, `mgmt`, `dvnt`, `dvntm`, `device`, `mqtt`, `artifacts`.
- `device` is refused as a certificate label: it holds a tenant's device names.
- `deevnet-kit regen-certs` refuses on a Deevnet Pi, where it would sign with the card's CA.

### Upgrading

- `DEEVNET_CERTIFICATE_SITES` (optional, comma-separated): the sites a certificate may name.
  Unset means this site alone.
- The Tenant Service CA's signing role must allow names two labels under the root, not only
  under the site's zone: deevnet.mgmt sets it.
- Nothing changes for a card until `cert install` runs. After it, re-export each app's `kit.env`:
  its broker host and CA file change.

## 0.14.0 (2026-10-25)

### Added

- **`deevnet-api reseal`** moves every stored tenant secret to the current Transit key and exits
  (CHG-0036). It runs in the API's container with its environment:
  `podman exec deevnet-api /usr/local/bin/deevnet-api reseal`. It prints how many values moved,
  were already current, and opened under neither key, and fails if any did not open, so the
  previous key is not retired while a value still needs it. A second run moves nothing.
- `OPENBAO_TRANSIT_KEY_PREVIOUS`: the key being replaced. While it is set, a ciphertext the
  current key refuses is tried with it, so tenants keep working between the switch and the
  reseal.

### Upgrading

- To move to a new Transit key: set `OPENBAO_TRANSIT_KEY` to the new key and
  `OPENBAO_TRANSIT_KEY_PREVIOUS` to the old, deploy, run `reseal`, then unset the previous key.
  The API's policy needs decrypt on both keys meanwhile.

## 0.13.0 (2026-10-25)

### Changed

- **A sealed OpenBao is unavailable, not a lost secret** (CHG-0052, ADR-0042 §3). While OpenBao
  is sealed or unreachable, tenant work answers `503` with an error that says so, before
  anything changes. A stored secret is no longer marked unreadable, emptied or re-minted because
  of it: before, a reconcile against a sealed store would have replaced working log tokens, the
  dashboard password and Wi-Fi keys. A ciphertext OpenBao answers and refuses (a rebuilt Transit
  key) is still a lost secret, as before.
- A tenant token presented while OpenBao is sealed gets `503`, not `401`.
- `/readyz` reports `openbao` (`ok`, `sealed`, `uninitialized`, `unreachable`) and is `503`
  unless it is `ok`.
- **The API starts while OpenBao is sealed.** It used to exit when it could not read its backend
  credentials, and restart until OpenBao opened. It now serves readiness, answers `503` on `/v1`,
  and reads them as soon as OpenBao opens. A configuration error still stops it.

### Upgrading

- A deploy's readiness wait fails while OpenBao is sealed. The `deevnet_api` role says so in its
  message; unseal and run it again.

## 0.12.0 (2026-10-18)

### Added

- **Extra names and addresses on a Pi's server certificate** (`deevnet-kit`, CHG-0050). A Pi
  with names in a site's DNS, or about to move to a network where it will have another address,
  can have its certificate carry them first. `names=` in `deevnet-kit.txt` sets them on first
  boot; `deevnet-kit names [list | set | add | rm]` changes them later, and `regen-certs`
  applies them. They are kept in `/etc/deevnet-kit/names`, one a line. Wildcards are refused.

### Changed

- `deevnet-kit regen-certs` restarts Grafana as well as the broker and vmauth. Grafana presents
  the same certificate on 3000 and kept the old one until it was restarted.

### Upgrading

- Nothing changes for a card that sets no names. A card initialized on 0.11.0 or earlier can be
  given names with `deevnet-kit names set` and `regen-certs`; no reflash.

## 0.11.0 (2026-10-11)

### Added

- **Server certificates for tenants' own services** (ADR-0037, CHG-0047):
  `PUT`, `GET` and `DELETE /v1/tenants/{name}/certificates/{certificate}`, and `GET` of the list.
  A tenant sends a signing request for a label in its own zone; the site's Tenant Service CA, in
  OpenBao, signs a one-year server certificate, and it comes back with the chain a server
  presents. The request is read for its public key alone. Asking again returns the same
  certificate until sixty days before it expires. Nothing is revoked, and nothing renews by
  itself.
- A documentation site, https://deevnet.github.io/deevnet-provisioning-api/, with the API
  reference rendered from `api/openapi.yaml`.
- `api/openapi.yaml`, an OpenAPI 3.1 specification, as the contract. It replaces
  `docs/api-v1.md`, and tests fail when it and the code disagree on a route or a wire field.

### Upgrading

- Certificates are off until `OPENBAO_TENANT_SERVICE_MOUNT` names the Tenant Service CA's mount.
  A site without one needs to change nothing. A site with one adds the variable, and `update` on
  `<mount>/sign/tenant-service` to the service's OpenBao policy.
- The database gains a table, `tenant_certificates`, by migration `0010`. It runs at start.

## 0.10.0 (2026-10-06)

### Added

- **Fixed addresses for tenants' devices** (ADR-0035, CHG-0044):
  `POST`, `GET` and `DELETE /v1/tenants/{name}/devices/{device}/address`. The API allocates an
  address from the range a site sets aside, reserves it on the DHCP server for the device's MAC,
  and publishes the device's name in the tenant's zone. A reconcile puts reservations back.
- `deevnet-kit` exports the Pi's certificate authority as `deevnet-kit-ca.pem` (CHG-0031).

### Changed

- **Backend TLS is verified by default.** `PROXMOX_INSECURE_TLS`, `OPNSENSE_INSECURE_TLS` and
  `OMADA_INSECURE_TLS` now default to `false`.

### Upgrading

- **A backend still serving a self-signed certificate must be named.** Set its
  `*_INSECURE_TLS` variable to `true`, or the API fails to reach it.
- **Fixed addresses are off until configured.** Set `DEEVNET_IOT_ADDRESS_RANGES` to turn them on.

## 0.9.1 (2026-09-27)

### Changed

- A workload no longer runs a package upgrade on first boot, so it is reachable sooner and its
  packages are what the template carried.

## 0.9.0 (2026-09-27)

### Added

- **A tenant's `ssh_keys` reach its workloads**, and the workload reports the account they
  landed on as `login_user` (CHG-0028).
- **Admission issues a Wi-Fi key for the tenant developer network** (CHG-0029), in the trust
  class `DEEVNET_ADMISSION_WIFI_CLASS` names. `DELETE /v1/admissions/{name}` revokes the key of
  an admission never used.
- **A Wi-Fi key may bind to one client** with `mac` (CHG-0029).
- The state store's admin client can use TLS, verified against the site's certificate authority:
  `MINIO_ADMIN_TLS` and `MINIO_ADMIN_CACERT` (CHG-0030).
- `deevnet-kit` writes the app's broker login to `kit.env`, and sets the Pi's host name and
  Wi-Fi at first boot.

### Changed

- **Deleting a tenant removes its broker accounts** with it (CHG-0028).

## 0.8.1 (2026-09-24)

### Added

- `deevnet-kit selftest`, and a starter dashboard on the take-home Pi.

## 0.8.0 (2026-09-24)

### Added

- **A dashboard organization per tenant** (ADR-0024, CHG-0024). Creating a tenant creates its
  organization, an Editor login and three log data sources with fixed UIDs, and returns the
  login in `dashboard`. The password is also returned on a reconcile.
- **`deevnet-kit`**, the API's stand-in on a take-home Raspberry Pi.

## 0.7.0 (2026-09-22)

### Changed

- **The `log` topic level is reserved for devices' own logs** (ADR-0027 §3). A device account
  may publish only `log/<its own device>`; a workload account may subscribe under `log/` and
  not publish there.

### Upgrading

- A broker account whose patterns reach into `log/` in a way this forbids is refused the next
  time it is applied.

## 0.6.0 (2026-09-22)

### Added

- **Log store tokens for each tenant** (CHG-0020): an ingest token and a read token, returned in
  `log` on create and on reconcile, with the tenant's partition family in `account_id`.
- `deevnet-log-user`, the writer that maintains the log store's users.

## 0.5.1 (2026-09-20)

### Fixed

- The broker account writer's connection pins the host key's algorithm as well as the key, so
  it no longer fails against a host that offers several.

## 0.5.0 (2026-09-20)

### Added

- **Broker accounts** (CHG-0016): `POST`, `GET` and `DELETE /v1/tenants/{name}/broker-accounts`.
  The API issues a tenant's MQTT accounts, writes the tenant prefix onto every topic pattern,
  and keeps only a hash of the password.
- `deevnet-broker-account`, the writer that puts an account into the broker's database.

## 0.4.0 (2026-09-20)

### Added

- **The device registry**: `POST`, `GET` and `DELETE /v1/tenants/{name}/devices`. An entry is a
  device's identity and grants it nothing.

## 0.3.1 (2026-09-18)

### Fixed

- Revoking a tenant's last Wi-Fi key no longer fails. The wireless controller refuses an empty
  key profile, so the API leaves one unusable placeholder entry in it.

## 0.3.0 (2026-09-18)

### Added

- **Wi-Fi keys**: `POST`, `GET` and `DELETE /v1/tenants/{name}/wifi-keys`. One key per tenant
  per trust class; the API chooses the password and takes the SSID and VLAN from the class.

## 0.2.6 (2026-09-17)

### Changed

- A workload is given a recursive resolver, not the authoritative tenant DNS server.

### Upgrading

- **`DEEVNET_WORKLOAD_RESOLVER` is a new required site variable.**

## 0.2.5 (2026-09-17)

### Added

- `secrets_stored` on a tenant read: whether the API can still read the secrets it holds.

## 0.2.4 (2026-09-17)

### Fixed

- A stored secret that can no longer be opened loses that secret, not the whole tenant: the
  tenant still reads, and supplies the secret again.

## 0.2.3 (2026-09-17)

### Changed

- The audit log names the caller, and changes to published names are audited.

## 0.2.2 (2026-09-17)

### Fixed

- A tenant whose registry row is gone is answered `404`, not `401`, so its provider restores it.

## 0.2.1 (2026-09-17)

### Fixed

- A name published beside a workload no longer takes over the workload's reverse record.

## 0.2.0 (2026-09-17)

### Added

- **Tenants**: create, restore, resume, read, reconcile and delete, with index allocation
  against the registry and the fabric (ADR-0015).
- **Admission and tenant tokens**: `POST /v1/admissions` issues a single-use enrollment token,
  and a tenant's own token verifies without the registry (ADR-0015 §10).
- **Workloads and published names**: `/v1/tenants/{name}/workloads` and `/records`
  (ADR-0015 §11–§13).
- **Secrets from OpenBao**, sealing of stored tenant secrets, and TLS (ADR-0016).
- **An agent token** that reads `GET /v1/fabric/egress` and nothing else (ADR-0015 §7).

## 0.1.0 (2026-09-14)

The first tagged release.

### Added

- The service shell: `/healthz`, `/readyz`, `/version`, and a token-gated `/v1`.
