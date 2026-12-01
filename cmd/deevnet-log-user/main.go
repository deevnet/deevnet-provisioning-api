// deevnet-log-user maintains the log store's vmauth users.
//
// It is invoked two ways, and both render the same file from the same inputs:
//
//   - by sshd, as a forced command, with one logauth.Request on stdin. That is
//     the Deevnet API adding or removing one tenant's users (CHG-0020), or
//     purging a deleted tenant's log lines (CHG-0065).
//   - by Ansible, as "--render", after it has written the base file. That is
//     the substrate re-asserting the store's configuration. "--render
//     --no-reload" renders without asking vmauth to re-read it, which is how
//     the file is put in place before vmauth has started: it will not start
//     without one, and it cannot be reloaded before it is running.
//
// Neither owns auth.yml. Ansible owns base.json, this program owns
// users.d/<tenant>.json, and auth.yml is generated from both - so an Ansible
// run cannot drop a tenant's users and a writer run cannot drop the operator's.
//
// Three prohibitions, as for deevnet-broker-account:
//
//   - It never reads SSH_ORIGINAL_COMMAND. What the caller typed is not input;
//     the key is pinned to this program with command=.
//   - It never renders a value it has not validated. Everything it writes into
//     YAML is constrained by logauth's validation to characters that cannot end
//     a scalar early, so the document cannot be broken out of.
//   - It never returns detail to the caller. One Response goes to stdout;
//     anything worth reading goes to stderr, which sshd carries back to the
//     API's log.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/deevnet/deevnet-provisioning-api/internal/logauth"
)

// configPath is fixed, not taken from the environment or the command line.
// sshd passes the client no environment, and a fixed path cannot be redirected
// by a caller.
const configPath = "/etc/deevnet/log-user.json"

type config struct {
	Comment string `json:"_comment"`
	// Base is what Ansible owns: the backend URL and the operator and bridge
	// tokens.
	Base string `json:"base"`
	// UsersDir holds one file per tenant, owned by this program.
	UsersDir string `json:"users_dir"`
	// AuthFile is the generated vmauth configuration.
	AuthFile string `json:"auth_file"`
	// ReloadURL is vmauth's internal listener, which is loopback-only, so this
	// program needs no privilege to ask for a reload.
	ReloadURL      string `json:"reload_url"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	// StoreURL is VictoriaLogs' own loopback listener, which serves the delete
	// API (-delete.enable). Empty: this host does not purge, and a purge
	// request is refused. vmauth does not route /delete/*, so this program is
	// the only caller of it that a network peer can reach (CHG-0065).
	StoreURL string `json:"store_url,omitempty"`
	// PurgeTimeoutSeconds bounds a purge, which waits for the store's delete
	// tasks to finish: they rewrite stored data, so they take longer than a
	// reload.
	PurgeTimeoutSeconds int `json:"purge_timeout_seconds,omitempty"`
	// MetricsDeleteURL is the metrics store's vmselect on loopback, and
	// MetricsDeleteKeyFile the file holding its -deleteAuthKey. Both or
	// neither: set, and a purge also deletes the tenant's metrics (ADR-0023,
	// CHG-0070), so a removed tenant leaves none behind (CHG-0065). vmauth
	// routes no tenant to /delete/, so this program is again the only caller
	// a network peer can reach.
	MetricsDeleteURL     string `json:"metrics_delete_url,omitempty"`
	MetricsDeleteKeyFile string `json:"metrics_delete_key_file,omitempty"`
	// Alerting is the tenants' alerting on this host (ADR-0023 §5, CHG-0071).
	// Absent: no alerting, and an alerts request is refused.
	Alerting *alertingConfig `json:"alerting,omitempty"`

	// renderMode is Ansible's --render, set at run time and never read from
	// the file: there, an Alertmanager that is not running yet is not a
	// failure, because it reads its configuration when it starts.
	renderMode bool
}

// base is the half of the configuration the substrate owns.
type base struct {
	Comment string `json:"_comment"`
	Backend string `json:"backend"`
	// OperatorToken reads every partition, one at a time.
	OperatorToken string `json:"operator_token"`
	// BridgeToken is the MQTT bridge's single token (ADR-0027 §4). Empty until
	// the bridge exists, and then the bridge user is not rendered at all.
	BridgeToken string `json:"bridge_token"`
	// MetricsInsert and MetricsSelect are the metrics store's vminsert and
	// vmselect (ADR-0023 §2, CHG-0070), as vmauth reaches them. Both or
	// neither: empty, and no metrics route is rendered, which is how this
	// program runs on a store that has no metrics.
	MetricsInsert string `json:"metrics_insert,omitempty"`
	MetricsSelect string `json:"metrics_select,omitempty"`
	// IngestMaxConcurrentRequests caps each tenant's ingest user: vmauth's
	// max_concurrent_requests (ADR-0022 §6, ADR-0023 §6). A request over it
	// waits up to vmauth's -maxQueueDuration, then is answered 429, so a noisy
	// tenant is slowed and the others are not. Zero renders no cap, and the
	// user has vmauth's -maxConcurrentPerUserRequests (100), which is how this
	// program runs where nobody has set one.
	IngestMaxConcurrentRequests int `json:"ingest_max_concurrent_requests,omitempty"`
}

// metrics reports whether the metrics routes are rendered, and refuses half a
// configuration: a store with only one of the two would hand tenants a write
// they cannot read back, or a read of nothing.
func (b base) metrics() (bool, error) {
	switch {
	case b.MetricsInsert == "" && b.MetricsSelect == "":
		return false, nil
	case b.MetricsInsert == "" || b.MetricsSelect == "":
		return false, errors.New("the base file names one of metrics_insert and metrics_select without the other")
	}
	for _, u := range []string{b.MetricsInsert, b.MetricsSelect} {
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return false, fmt.Errorf("metrics backend %q is not an http(s) URL", u)
		}
	}
	return true, nil
}

// metricsInsert and metricsSelect are the url_prefix of one partition. The
// partition is in the path, where the store takes it in preference to any
// header (and the store runs with header tenancy off besides), and vmauth
// appends the caller's path, which src_paths has already fixed to one of a
// short list. So the caller's whole request names nothing but the endpoint.
func (b base) metricsInsert(account, project int) string {
	return fmt.Sprintf("%s/insert/%d:%d/prometheus", strings.TrimRight(b.MetricsInsert, "/"), account, project)
}

func (b base) metricsSelect(account, project int) string {
	return fmt.Sprintf("%s/select/%d:%d/prometheus", strings.TrimRight(b.MetricsSelect, "/"), account, project)
}

// tenantFile is one tenant's users, as this program stores them.
type tenantFile struct {
	Version     int    `json:"version"`
	Tenant      string `json:"tenant"`
	Index       int    `json:"index"`
	IngestToken string `json:"ingest_token"`
	ReadToken   string `json:"read_token"`
}

func main() {
	render := len(os.Args) > 1 && os.Args[1] == "--render"
	noReload := false
	for _, a := range os.Args[1:] {
		if a == "--no-reload" {
			noReload = true
		}
	}

	if render {
		// Ansible's path: no request, no response document, an exit status and
		// whatever is on stderr.
		if err := renderOnly(noReload); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	resp := run()
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(resp); err != nil {
		fmt.Fprintln(os.Stderr, "writing response:", err)
		os.Exit(1)
	}
	if !resp.OK {
		os.Exit(1)
	}
}

func renderOnly(noReload bool) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	cfg.renderMode = true
	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout())
	defer cancel()
	return regenerate(ctx, cfg, noReload)
}

// run does the work and always produces a Response. The error text it returns
// to the caller says what is wrong with the request, never what is wrong with
// this host.
func run() logauth.Response {
	resp := logauth.Response{Version: logauth.Version}

	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "loading config:", err)
		resp.Message = "the writer is not configured correctly"
		return resp
	}

	req, err := logauth.Decode(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "decoding request:", err)
		resp.Message = "the request could not be read"
		return resp
	}
	if err := req.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "invalid request:", err)
		resp.Message = err.Error()
		return resp
	}

	if req.Op == logauth.OpPurge {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.purgeTimeout())
		defer cancel()
		if err := purge(ctx, cfg, req); err != nil {
			fmt.Fprintln(os.Stderr, "purging:", err)
			resp.Message = "the tenant's log lines could not be purged"
			if errors.Is(err, errPurgeRefused) {
				resp.Message = err.Error()
			}
			return resp
		}
		resp.OK = true
		return resp
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout())
	defer cancel()

	if req.Op == logauth.OpAlerts {
		// A dry run of the tenant's rules comes before anything is kept, so
		// this one gets a longer bound than a users change.
		actx, acancel := context.WithTimeout(context.Background(), cfg.timeout()+20*time.Second)
		defer acancel()
		var bad *invalidRules
		switch err := putAlerts(actx, cfg, req); {
		case errors.As(err, &bad):
			fmt.Fprintln(os.Stderr, "refusing the tenant's rules:", err)
			resp.Message, resp.Invalid = bad.msg, true
			return resp
		case errors.Is(err, errNoAlerting), errors.Is(err, errNoUsers):
			fmt.Fprintln(os.Stderr, "alerts:", err)
			resp.Message = err.Error()
			return resp
		case err != nil:
			fmt.Fprintln(os.Stderr, "writing alerts:", err)
			resp.Message = "the tenant's alerting could not be written"
			return resp
		}
		if err := regenerate(actx, cfg, false); err != nil {
			fmt.Fprintln(os.Stderr, "regenerating:", err)
			resp.Message = "the store's configuration could not be regenerated"
			return resp
		}
		resp.OK = true
		return resp
	}

	path := filepath.Join(cfg.UsersDir, req.Tenant+".json")
	existed := fileExists(path)

	switch req.Op {
	case logauth.OpPut:
		f := tenantFile{
			Version:     logauth.Version,
			Tenant:      req.Tenant,
			Index:       req.Index,
			IngestToken: req.IngestToken,
			ReadToken:   req.ReadToken,
		}
		body, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "encoding tenant file:", err)
			resp.Message = "the tenant's users could not be written"
			return resp
		}
		// 0600: this file holds two bearer tokens.
		if err := writeFile(path, append(body, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "writing tenant file:", err)
			resp.Message = "the tenant's users could not be written"
			return resp
		}
	case logauth.OpDelete:
		// The alerting state first: its vmalert reads as the user removed
		// next, and its phone login goes with it.
		if err := removeAlerts(cfg, req.Tenant); err != nil {
			fmt.Fprintln(os.Stderr, "removing alerts file:", err)
			resp.Message = "the tenant's alerting could not be removed"
			return resp
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "removing tenant file:", err)
			resp.Message = "the tenant's users could not be removed"
			return resp
		}
	}

	// A request always reloads: the API must not be told a token is live while
	// the store is still serving the previous configuration.
	if err := regenerate(ctx, cfg, false); err != nil {
		fmt.Fprintln(os.Stderr, "regenerating:", err)
		resp.Message = "the store's configuration could not be regenerated"
		return resp
	}

	resp.OK = true
	resp.Existed = existed
	return resp
}

// regenerate renders auth.yml from the base file and every tenant file, then
// asks vmauth to reload. The rendered file is written to a temporary name and
// renamed, so a reader never sees a half-written configuration.
func regenerate(ctx context.Context, cfg config, noReload bool) error {
	b, err := loadBase(cfg.Base)
	if err != nil {
		return err
	}
	tenants, err := loadTenants(cfg.UsersDir)
	if err != nil {
		return err
	}
	doc, err := render(b, tenants)
	if err != nil {
		return err
	}
	if err := writeFile(cfg.AuthFile, doc, 0o640); err != nil {
		return fmt.Errorf("writing %s: %w", cfg.AuthFile, err)
	}
	if !noReload {
		if err := reload(ctx, cfg.ReloadURL); err != nil {
			return err
		}
	}
	// After vmauth: a tenant's vmalert queries through the users just loaded.
	return regenerateAlerting(ctx, cfg, tenants, noReload)
}

// render builds the whole vmauth configuration.
//
// Every url_map entry sets both partition headers, because VictoriaLogs'
// default is the substrate partition (0, 0): an entry that forgot them would
// fail OPEN into substrate logs rather than closed. vmauth replaces a caller's
// header of the same name, so a caller cannot choose its own partition.
//
// A caller selects among the partitions its own user has by sending
// X-Deevnet-Partition: <account>-<project>. That header only chooses between
// entries this file already contains, and each entry then overwrites the
// partition headers and clears the selector.
func render(b base, tenants []tenantFile) ([]byte, error) {
	if b.Backend == "" {
		return nil, errors.New("the base file names no backend")
	}
	if err := validToken("operator_token", b.OperatorToken); err != nil {
		return nil, err
	}
	withMetrics, err := b.metrics()
	if err != nil {
		return nil, err
	}
	if b.IngestMaxConcurrentRequests < 0 {
		return nil, fmt.Errorf("ingest_max_concurrent_requests is %d; it is a count, or 0 for vmauth's default", b.IngestMaxConcurrentRequests)
	}

	var w bytes.Buffer
	fmt.Fprintf(&w, "# Generated by deevnet-log-user. Do not edit.\n")
	fmt.Fprintf(&w, "#\n")
	fmt.Fprintf(&w, "# Sources: the base file (Ansible) and %d tenant file(s) (the Deevnet API).\n", len(tenants))
	fmt.Fprintf(&w, "# Editing this file by hand lasts until the next tenant is created.\n\n")
	fmt.Fprintf(&w, "users:\n")

	// The operator: reads any partition, one at a time (ADR-0022, Q1).
	// The substrate partition is the default when no selector is sent.
	operator := []route{{paths: selectPaths, account: 0, project: 0}}
	for _, t := range tenants {
		for _, p := range []int{0, 1, 2} {
			operator = append(operator, route{paths: selectPaths, selector: partition(t.Index, p), account: t.Index, project: p})
		}
		// Metrics have two partitions per tenant, (index, 0) and (index, 1), and
		// no substrate partition, so the operator's metrics routes are selected
		// only: a read without a selector names no tenant and matches nothing.
		if withMetrics {
			for _, p := range metricsPartitions {
				operator = append(operator, route{paths: metricsReadPaths, selector: partition(t.Index, p),
					account: t.Index, project: p, prefix: b.metricsSelect(t.Index, p)})
			}
		}
	}
	// Ordered so the selector entries are tried before the catch-all.
	writeUser(&w, "operator-read", b.OperatorToken, b.Backend, 0, withSelectorsFirst(operator))

	for _, t := range tenants {
		if err := validTenant(t); err != nil {
			return nil, err
		}
		// Ingest: the tenant's own partition, and nothing else.
		// Metrics are written to the same partition, by the same token
		// (ADR-0023 §2).
		ingest := []route{{paths: insertPaths, account: t.Index, project: 0}}
		if withMetrics {
			ingest = append(ingest, route{paths: metricsWritePaths, account: t.Index, project: 0,
				prefix: b.metricsInsert(t.Index, 0)})
		}
		// Capped, so one tenant's shipping cannot take the store's capacity
		// from the rest (ADR-0022 §6).
		writeUser(&w, "ingest-"+t.Tenant, t.IngestToken, b.Backend, b.IngestMaxConcurrentRequests, ingest)
		// Read: its three log partitions and two metrics partitions, its own
		// first.
		reads := []route{{paths: selectPaths, account: t.Index, project: 0}}
		for _, p := range []int{0, 1, 2} {
			reads = append(reads, route{paths: selectPaths, selector: partition(t.Index, p), account: t.Index, project: p})
		}
		if withMetrics {
			reads = append(reads, route{paths: metricsReadPaths, account: t.Index, project: 0,
				prefix: b.metricsSelect(t.Index, 0)})
			for _, p := range metricsPartitions {
				reads = append(reads, route{paths: metricsReadPaths, selector: partition(t.Index, p),
					account: t.Index, project: p, prefix: b.metricsSelect(t.Index, p)})
			}
		}
		writeUser(&w, "read-"+t.Tenant, t.ReadToken, b.Backend, 0, withSelectorsFirst(reads))
	}

	// The MQTT bridge: one user, one entry per tenant, selected by the tenant
	// header the bridge sets (ADR-0027, open question 1). It writes each
	// tenant's device partition and can reach no other.
	if b.BridgeToken != "" {
		if err := validToken("bridge_token", b.BridgeToken); err != nil {
			return nil, err
		}
		var routes []route
		for _, t := range tenants {
			routes = append(routes, route{
				paths:    insertPaths,
				selector: tenantSelector(t.Tenant),
				account:  t.Index,
				project:  2,
			})
		}
		// With no tenants there is nothing the bridge may write, and a user
		// with no url_map would be a configuration error, so it is omitted.
		if len(routes) > 0 {
			writeUser(&w, "mqtt-bridge", b.BridgeToken, b.Backend, 0, routes)
		}
	}

	return w.Bytes(), nil
}

const (
	selectPaths = `["/select/.*"]`
	insertPaths = `["/insert/.*"]`

	// The metrics paths are an allowlist of the Prometheus API, never a
	// pattern over the store's own paths. The store's /insert/multitenant/ and
	// /select/multitenant/ are always on and cross every tenant, and its
	// /delete/ removes series, so a tenant's request must never be able to
	// name them; a fixed list of plain Prometheus paths can't (CHG-0070,
	// Step 1, finding 1). Anything under /insert/ or /select/ is a log route,
	// whose backend is the log store.
	metricsWritePaths = `["/api/v1/write", "/api/v1/import/prometheus"]`
	metricsReadPaths  = `["/api/v1/(query|query_range|query_exemplars|series|labels|label/[^/]+/values|metadata|status/buildinfo)"]`

	// partitionHeader selects between the partitions a user already has.
	partitionHeader = "X-Deevnet-Partition"
	// tenantHeader is how the bridge says which tenant a message came from.
	tenantHeader = "X-Deevnet-Tenant"
)

// metricsPartitions are the metrics a tenant reads: what it ships, and what
// the substrate publishes about it. Devices' (index, 2) is logs only.
var metricsPartitions = []int{0, 1}

type route struct {
	paths    string
	selector string // a full "Name: value" header match, or empty for the catch-all
	account  int
	project  int
	// prefix is the url_prefix, when it is not the log store's backend. The
	// metrics store takes the partition in the path, so its prefix carries it.
	prefix string
}

func partition(account, project int) string {
	return fmt.Sprintf("%s: %d-%d", partitionHeader, account, project)
}

func tenantSelector(name string) string {
	return fmt.Sprintf("%s: %s", tenantHeader, name)
}

// withSelectorsFirst puts every entry carrying a selector before the catch-all,
// because vmauth takes the first entry that matches.
func withSelectorsFirst(in []route) []route {
	var sel, catch []route
	for _, r := range in {
		if r.selector == "" {
			catch = append(catch, r)
		} else {
			sel = append(sel, r)
		}
	}
	return append(sel, catch...)
}

// writeUser writes one user. maxConcurrent above zero is its
// max_concurrent_requests; zero leaves it at vmauth's per-user default.
func writeUser(w *bytes.Buffer, name, token, backend string, maxConcurrent int, routes []route) {
	fmt.Fprintf(w, "  - name: %q\n", name)
	fmt.Fprintf(w, "    bearer_token: %q\n", token)
	if maxConcurrent > 0 {
		fmt.Fprintf(w, "    max_concurrent_requests: %d\n", maxConcurrent)
	}
	fmt.Fprintf(w, "    url_map:\n")
	for _, r := range routes {
		fmt.Fprintf(w, "      - src_paths: %s\n", r.paths)
		if r.selector != "" {
			fmt.Fprintf(w, "        src_headers: [%q]\n", r.selector)
		}
		prefix := backend
		if r.prefix != "" {
			prefix = r.prefix
		}
		fmt.Fprintf(w, "        url_prefix: %q\n", prefix)
		// The partition headers are set on every route, the metrics ones
		// included: the log store needs them, and on a metrics route they
		// name the same partition as the path.
		fmt.Fprintf(w, "        headers:\n")
		fmt.Fprintf(w, "          - \"AccountID: %d\"\n", r.account)
		fmt.Fprintf(w, "          - \"ProjectID: %d\"\n", r.project)
		// Clear the selectors on the way to the backend: they are this proxy's
		// business, not the store's.
		fmt.Fprintf(w, "          - %q\n", partitionHeader+":")
		fmt.Fprintf(w, "          - %q\n", tenantHeader+":")
	}
}

func validTenant(t tenantFile) error {
	r := logauth.Request{Version: logauth.Version, Op: logauth.OpPut, Tenant: t.Tenant, Index: t.Index,
		IngestToken: t.IngestToken, ReadToken: t.ReadToken}
	if err := r.Validate(); err != nil {
		return fmt.Errorf("tenant file for %q: %w", t.Tenant, err)
	}
	return nil
}

func validToken(field, tok string) error {
	r := logauth.Request{Version: logauth.Version, Op: logauth.OpPut, Tenant: "x", Index: 1,
		IngestToken: tok, ReadToken: tok + "x"}
	if err := r.Validate(); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	return nil
}

func loadConfig() (config, error) {
	f, err := os.Open(configPath)
	if err != nil {
		return config{}, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var cfg config
	if err := dec.Decode(&cfg); err != nil {
		return config{}, err
	}
	if cfg.Base == "" || cfg.UsersDir == "" || cfg.AuthFile == "" || cfg.ReloadURL == "" {
		return config{}, errors.New("base, users_dir, auth_file and reload_url are all required")
	}
	if err := cfg.Alerting.validate(); err != nil {
		return config{}, err
	}
	return cfg, nil
}

func (c config) timeout() time.Duration {
	if c.TimeoutSeconds <= 0 {
		return 10 * time.Second
	}
	return time.Duration(c.TimeoutSeconds) * time.Second
}

func (c config) purgeTimeout() time.Duration {
	if c.PurgeTimeoutSeconds <= 0 {
		return 120 * time.Second
	}
	return time.Duration(c.PurgeTimeoutSeconds) * time.Second
}

// errPurgeRefused is a purge this program will not run, as opposed to one the
// store failed. Its message goes back to the caller.
var errPurgeRefused = errors.New("purge refused")

// deleteTask is one entry of the store's /delete/active_tasks.
type deleteTask struct {
	TaskID    string `json:"task_id"`
	Filter    string `json:"filter"`
	TenantIDs []struct {
		AccountID int `json:"account_id"`
		ProjectID int `json:"project_id"`
	} `json:"tenant_ids"`
}

// purge deletes every log line in a deleted tenant's three partitions, through
// VictoriaLogs' delete API (v1.52: POST /delete/run_task?filter=..., one task
// per tenant, the tenant taken from the AccountID and ProjectID headers; the
// task is done when /delete/active_tasks stops listing it).
//
// It refuses while any tenant file still names the index: that tenant's users
// can still write there, or a new tenant already has the index, and either way
// the lines are not the deleted tenant's to remove. The API sends the purge
// after removing the users, and before the registry frees the index.
//
// A repeated purge converges: a task still running for a partition is waited
// for rather than started again, and deleting from an empty partition is a
// task that finishes at once.
func purge(ctx context.Context, cfg config, req logauth.Request) error {
	if cfg.StoreURL == "" {
		return fmt.Errorf("%w: this host is not configured to purge (no store_url)", errPurgeRefused)
	}
	tenants, err := loadTenants(cfg.UsersDir)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		if t.Tenant == req.Tenant || t.Index == req.Index {
			return fmt.Errorf("%w: tenant %s still has users for index %d", errPurgeRefused, t.Tenant, t.Index)
		}
	}

	if (cfg.MetricsDeleteURL == "") != (cfg.MetricsDeleteKeyFile == "") {
		return fmt.Errorf("%w: metrics_delete_url and metrics_delete_key_file are both needed, or neither", errPurgeRefused)
	}
	// Metrics first: their delete is synchronous and quick, and if it fails
	// the purge is retried whole, which the log tasks below tolerate.
	if cfg.MetricsDeleteURL != "" {
		if err := purgeMetrics(ctx, cfg, req.Index); err != nil {
			return err
		}
	}

	base := strings.TrimSuffix(cfg.StoreURL, "/")
	active, err := activeDeleteTasks(ctx, base)
	if err != nil {
		return err
	}
	waiting := map[string]bool{}
	for _, part := range req.ReadPartitions() {
		account, project := part[0], part[1]
		if id := runningTaskFor(active, account, project); id != "" {
			waiting[id] = true
			continue
		}
		id, err := runDeleteTask(ctx, base, account, project)
		if err != nil {
			return fmt.Errorf("partition %d:%d: %w", account, project, err)
		}
		waiting[id] = true
	}

	for {
		active, err := activeDeleteTasks(ctx, base)
		if err != nil {
			return err
		}
		left := 0
		for _, t := range active {
			if waiting[t.TaskID] {
				left++
			}
		}
		if left == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%d delete tasks still running: %w", left, ctx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// runningTaskFor is a task already deleting everything in one partition.
func runningTaskFor(active []deleteTask, account, project int) string {
	for _, t := range active {
		if t.Filter != "*" || len(t.TenantIDs) != 1 {
			continue
		}
		if t.TenantIDs[0].AccountID == account && t.TenantIDs[0].ProjectID == project {
			return t.TaskID
		}
	}
	return ""
}

// purgeMetrics deletes every series in a tenant's two metrics partitions,
// through vmselect's delete API (v1.156: POST
// /delete/<accountID>:<projectID>/prometheus/api/v1/admin/tsdb/delete_series,
// with match[] and the -deleteAuthKey as authKey). The partition is in the
// path, so nothing in the request can name another tenant's. The key goes in
// the body, not the URL, so it is in no access log. Deleting from an empty
// partition succeeds, so a repeated purge converges.
func purgeMetrics(ctx context.Context, cfg config, index int) error {
	raw, err := os.ReadFile(cfg.MetricsDeleteKeyFile)
	if err != nil {
		return fmt.Errorf("metrics delete key: %w", err)
	}
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return errors.New("metrics delete key: the file is empty")
	}
	base := strings.TrimSuffix(cfg.MetricsDeleteURL, "/")
	for _, project := range metricsPartitions {
		form := url.Values{"match[]": {`{__name__=~".+"}`}, "authKey": {key}}
		path := fmt.Sprintf("/delete/%d:%d/prometheus/api/v1/admin/tsdb/delete_series", index, project)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return fmt.Errorf("metrics partition %d:%d: %w", index, project, err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
			return fmt.Errorf("metrics partition %d:%d: %s: %s", index, project, resp.Status, strings.TrimSpace(string(body)))
		}
	}
	return nil
}

func runDeleteTask(ctx context.Context, base string, account, project int) (string, error) {
	body := strings.NewReader("filter=" + url.QueryEscape("*"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/delete/run_task", body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Both set, always: a missing header is VictoriaLogs' default 0, the
	// substrate partition.
	req.Header.Set("AccountID", strconv.Itoa(account))
	req.Header.Set("ProjectID", strconv.Itoa(project))
	var out struct {
		TaskID string `json:"task_id"`
	}
	if err := storeCall(req, &out); err != nil {
		return "", err
	}
	if out.TaskID == "" {
		return "", errors.New("the store started a delete task without an id")
	}
	return out.TaskID, nil
}

func activeDeleteTasks(ctx context.Context, base string) ([]deleteTask, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/delete/active_tasks", nil)
	if err != nil {
		return nil, err
	}
	var out []deleteTask
	if err := storeCall(req, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func storeCall(req *http.Request, out any) error {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", req.Method, req.URL.Path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s: %s", req.Method, req.URL.Path, resp.Status, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s %s: decoding: %w", req.Method, req.URL.Path, err)
	}
	return nil
}

func loadBase(path string) (base, error) {
	f, err := os.Open(path)
	if err != nil {
		return base{}, fmt.Errorf("opening base file: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var b base
	if err := dec.Decode(&b); err != nil {
		return base{}, fmt.Errorf("reading base file: %w", err)
	}
	return b, nil
}

// loadTenants reads every tenant file, in name order so the rendered document
// is stable and a diff means something changed.
func loadTenants(dir string) ([]tenantFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	var out []tenantFile
	for _, n := range names {
		body, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", n, err)
		}
		var t tenantFile
		if err := json.Unmarshal(body, &t); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", n, err)
		}
		out = append(out, t)
	}
	return out, nil
}

// writeFile writes through a temporary file in the same directory and renames,
// so a reader sees either the old file or the new one.
func writeFile(path string, body []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// reload asks vmauth to re-read its configuration. A write that is not followed
// by a reload is a credential the store does not honour yet, which is exactly
// the ambiguity the API must not be left with.
func reload(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("asking vmauth to reload: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vmauth refused the reload: %s", resp.Status)
	}
	return nil
}
