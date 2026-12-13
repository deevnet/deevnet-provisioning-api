package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/deevnet/deevnet-provisioning-api/internal/logauth"
	"github.com/deevnet/deevnet-provisioning-api/internal/tenant"
)

// The services the image runs, by unit name.
var units = []string{"mosquitto", "victorialogs", "vmauth", "deevnet-log-bridge", "grafana", "backend-dashboards",
	"vmstorage", "vminsert", "vmselect", "alertmanager", "ntfy", "backend-alerting"}

const (
	// The ports are Deevnet's, so an app moved from Deevnet changes a host
	// name and nothing else.
	brokerPort = 8883
	logPort    = 8427
	// Grafana's, as on Deevnet (CHG-0024).
	dashboardPort = 3000
	// Metrics are served by the same vmauth as logs, on the same port, as on
	// Deevnet (CHG-0070); the paths tell them apart.
	metricsPort = logPort

	// The metrics store's vminsert and vmselect on loopback, the ports
	// Deevnet's run on (CHG-0070). Given to deevnet-log-user, they make it
	// render the same per-tenant metrics routes it renders on Deevnet.
	metricsInsertURL = "http://127.0.0.1:8480/"
	metricsSelectURL = "http://127.0.0.1:8481/"

	// The bridge's broker account. The leading underscore keeps it out of
	// the <tenant>-<name> space: no tenant name starts with one.
	bridgeUser = "_log-bridge"

	// Owners on the image. mosquitto comes with its package; the image
	// creates the rest.
	mosquittoUser = "mosquitto"
	storeUser     = "victoria"
	tlsGroup      = "backend"

	defaultBootConfig = "/boot/firmware/backend.txt"
	// The card's settings file before the rename (ADR-0045). A card set up by
	// the old instructions is still read, for one release.
	legacyBootConfig = "/boot/firmware/deevnet-kit.txt"
	defaultTenant    = "pi"
)

// state is what init decides once and every later command reads.
type state struct {
	Version int    `json:"version"`
	Tenant  string `json:"tenant"`
	// Index is the tenant's number, which is in the partition selector an
	// app sends (X-Deevnet-Partition: <index>-2). Set it to the tenant's
	// index on Deevnet and that header does not change either.
	Index int `json:"index"`

	OperatorToken    string `json:"operator_token"`
	IngestToken      string `json:"ingest_token"`
	ReadToken        string `json:"read_token"`
	BridgeStoreToken string `json:"bridge_store_token"`
	BridgePassword   string `json:"bridge_password"`

	// Grafana (ADR-0024, CHG-0024). The admin is the Pi's owner's; the
	// tenant's login is what an app and its Terraform use, as on Deevnet.
	// DashboardOrg is 0 until `tenant2backend dashboards` has run once.
	GrafanaAdminPassword string `json:"grafana_admin_password"`
	GrafanaSecretKey     string `json:"grafana_secret_key"`
	DashboardPassword    string `json:"dashboard_password"`
	DashboardOrg         int    `json:"dashboard_org"`

	// PKI is empty while the card's own CA signs its certificate, "deevnet"
	// once a Tenant Service CA certificate is installed (tenant2backend cert
	// install, ADR-0041 §2), and "owner" once the owner's own CA signs it
	// (tenant2backend pki switch, ADR-0041 §3).
	PKI string `json:"pki,omitempty"`

	// The owner's own PKI, from pki init: the organization its CAs carry,
	// and the domains its issuing CA may name.
	OwnerOrg     string   `json:"owner_org,omitempty"`
	OwnerDomains []string `json:"owner_domains,omitempty"`

	// Alerting (CHG-0072). NotifyPassword is the phone's ntfy login, as the
	// API issues it on Deevnet; PublisherPassword is Alertmanager's, the only
	// login that may publish. Empty on a card made before alerting, and made
	// by the first alerts command.
	NotifyPassword    string `json:"notify_password,omitempty"`
	PublisherPassword string `json:"publisher_password,omitempty"`

	// Buckets (CHG-0073): silo's root login, made with the first bucket.
	SiloRootUser     string `json:"silo_root_user,omitempty"`
	SiloRootPassword string `json:"silo_root_password,omitempty"`
}

// kit holds the paths. root is empty on a Pi and a temporary directory in
// tests; nothing else about the program changes between the two.
type kit struct {
	root    string
	noOwner bool   // tests: skip chown, the users do not exist
	noExec  bool   // tests: do not run systemctl or deevnet-log-user
	tool    string // tests: the ceremony tool, in place of the image's
}

func newKit(root string) *kit { return &kit{root: root} }

func (k *kit) p(path string) string { return filepath.Join(k.root, path) }

func (k *kit) etc() string          { return k.p("/etc/backend") }
func (k *kit) stateFile() string    { return filepath.Join(k.etc(), "kit.json") }
func (k *kit) accountsDir() string  { return filepath.Join(k.etc(), "accounts") }
func (k *kit) tlsDir() string       { return filepath.Join(k.etc(), "tls") }
func (k *kit) caFile() string       { return filepath.Join(k.tlsDir(), "ca.pem") }
func (k *kit) bridgeEnv() string    { return filepath.Join(k.etc(), "log-bridge.env") }
func (k *kit) grafanaEnv() string   { return filepath.Join(k.etc(), "grafana.env") }
func (k *kit) logDir() string       { return filepath.Join(k.etc(), "log") }
func (k *kit) mosquittoDir() string { return k.p("/etc/mosquitto/backend") }

// --- init -----------------------------------------------------------------------

func (k *kit) cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultBootConfig, "the boot partition's backend.txt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(k.stateFile()); err == nil {
		// First boot runs once. Running it again would mint new tokens and a
		// new CA, and strand every app and device already configured.
		fmt.Println("already initialised; nothing to do")
		return nil
	}

	if *cfgPath == defaultBootConfig {
		*cfgPath = bootConfigOrLegacy(defaultBootConfig, legacyBootConfig)
	}
	bc, err := readBootConfig(*cfgPath)
	if err != nil {
		return err
	}
	// The host name first: the server certificate below names
	// <hostname>.local, and two cards at one meetup must not both be
	// raspberrypi.local.
	if err := k.applyHostname(bc.Hostname); err != nil {
		return err
	}
	if err := k.applyWiFi(bc, *cfgPath); err != nil {
		return err
	}
	st := state{Version: 1, Tenant: bc.Tenant, Index: bc.Index}
	for _, t := range []*string{&st.OperatorToken, &st.IngestToken, &st.ReadToken, &st.BridgeStoreToken, &st.BridgePassword,
		&st.GrafanaAdminPassword, &st.GrafanaSecretKey, &st.DashboardPassword, &st.PublisherPassword} {
		if *t, err = randomHex(32); err != nil {
			return err
		}
	}
	// The API's length for the phone's login: 48 letters or digits.
	if st.NotifyPassword, err = randomHex(24); err != nil {
		return err
	}
	if err := validState(st); err != nil {
		return err
	}

	for _, d := range []string{k.etc(), k.accountsDir(), k.tlsDir(), k.logDir(), k.mosquittoDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if err := k.issueCA(); err != nil {
		return err
	}
	if len(bc.Names) > 0 {
		if err := k.writeNames(bc.Names); err != nil {
			return err
		}
	}
	if err := k.issueServerCert(); err != nil {
		return err
	}
	// The state is written LAST of the secrets: its presence is what says
	// init finished, so a half-done init is retried rather than skipped.
	if err := k.renderAllFrom(st, false); err != nil {
		return err
	}
	if err := writeJSON(k.stateFile(), st, 0o600); err != nil {
		return err
	}
	fmt.Printf("initialised tenant %q (index %d); run: sudo tenant2backend export ~/tenant2backend\n", st.Tenant, st.Index)
	return nil
}

// bootSettings is what the owner wrote on the boot partition.
type bootSettings struct {
	Tenant string
	Index  int
	// Hostname, when set, replaces raspberrypi: the card is <hostname>.local.
	Hostname string
	// Wi-Fi, when WiFiSSID is set. The country is required with it: Raspberry
	// Pi OS keeps the radio blocked until one is set.
	WiFiSSID, WiFiPSK, WiFiCountry string
	// Names are extra names and addresses for the server certificate: a
	// site's DNS names for the Pi, or the address it will have on a network
	// it has not joined yet.
	Names []string
}

// readBootConfig reads key=value lines. A missing file is not an error: the
// card still has to come up, as tenant "pi".
// bootConfigOrLegacy picks the card's settings file: the old name's when it
// exists and the new one holds no setting (the image's template only).
func bootConfigOrLegacy(path, legacy string) string {
	if _, err := os.Stat(legacy); err != nil {
		return path
	}
	if hasSettings(path) {
		return path
	}
	return legacy
}

// hasSettings reports whether a settings file has any line that is not blank
// or a comment. A missing file has none.
func hasSettings(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line != "" && !strings.HasPrefix(line, "#") {
			return true
		}
	}
	return false
}

func readBootConfig(path string) (bootSettings, error) {
	bc := bootSettings{Tenant: defaultTenant, Index: 1}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return bc, nil
	}
	if err != nil {
		return bootSettings{}, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(sc.Text(), "\r")) // edited on Windows
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return bootSettings{}, fmt.Errorf("%s: %q is not key=value", path, line)
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "tenant":
			if val != "" {
				bc.Tenant = val
			}
		case "index":
			if val != "" {
				if bc.Index, err = strconv.Atoi(val); err != nil {
					return bootSettings{}, fmt.Errorf("%s: index %q is not a number", path, val)
				}
			}
		case "hostname":
			bc.Hostname = strings.ToLower(val)
		case "wifi_ssid":
			bc.WiFiSSID = val
		case "wifi_psk":
			bc.WiFiPSK = val
		case "wifi_country":
			bc.WiFiCountry = strings.ToUpper(val)
		case "names":
			if bc.Names, err = parseNames(val); err != nil {
				return bootSettings{}, fmt.Errorf("%s: names: %w", path, err)
			}
		default:
			return bootSettings{}, fmt.Errorf("%s: unknown key %q", path, key)
		}
	}
	if err := sc.Err(); err != nil {
		return bootSettings{}, err
	}
	if !tenant.ValidName(bc.Tenant) {
		return bootSettings{}, fmt.Errorf("%s: tenant %q is not a tenant name (1-8 lowercase alphanumerics, starting with a letter)", path, bc.Tenant)
	}
	if bc.Hostname != "" && !hostnameRE.MatchString(bc.Hostname) {
		return bootSettings{}, fmt.Errorf("%s: hostname %q is not a host name (1-63 letters, digits or dashes, not starting or ending with a dash)", path, bc.Hostname)
	}
	// An SSID with its password blanked is one applied on an earlier boot:
	// scrubPSK leaves it that way, and a first boot that stopped part way
	// reads this file again.
	if bc.WiFiSSID != "" && bc.WiFiPSK != "" {
		switch {
		case len(bc.WiFiSSID) > 32:
			return bootSettings{}, fmt.Errorf("%s: wifi_ssid is longer than 32 bytes", path)
		case len(bc.WiFiPSK) < 8 || len(bc.WiFiPSK) > 63:
			return bootSettings{}, fmt.Errorf("%s: wifi_psk must be 8 to 63 characters", path)
		case !countryRE.MatchString(bc.WiFiCountry):
			return bootSettings{}, fmt.Errorf("%s: wifi_country must be a two-letter country code, such as US; the radio stays off without one", path)
		}
	} else if bc.WiFiSSID == "" && bc.WiFiPSK != "" {
		return bootSettings{}, fmt.Errorf("%s: wifi_psk is set but wifi_ssid is not", path)
	}
	return bc, nil
}

var (
	hostnameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	countryRE  = regexp.MustCompile(`^[A-Z]{2}$`)
)

// validState applies the log store's own contract to what init chose, so a
// state the renderer would refuse is refused here, before anything is written.
func validState(st state) error {
	r := logauth.Request{Version: logauth.Version, Op: logauth.OpPut, Tenant: st.Tenant, Index: st.Index,
		IngestToken: st.IngestToken, ReadToken: st.ReadToken}
	return r.Validate()
}

func (k *kit) loadState() (state, error) {
	var st state
	b, err := os.ReadFile(k.stateFile())
	if errors.Is(err, os.ErrNotExist) {
		return st, fmt.Errorf("not initialised: run tenant2backend init (first boot does this)")
	}
	if errors.Is(err, os.ErrPermission) {
		return st, fmt.Errorf("%s is root's: run it with sudo", k.stateFile())
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("%s: %w", k.stateFile(), err)
	}
	return st, validState(st)
}

// --- rendering --------------------------------------------------------------------

func (k *kit) renderAll(reload bool) error {
	st, err := k.loadState()
	if err != nil {
		return err
	}
	return k.renderAllFrom(st, reload)
}

func (k *kit) renderAllFrom(st state, reload bool) error {
	if err := k.renderBroker(st, reload); err != nil {
		return err
	}
	// Before the log store: deevnet-log-user hashes the publisher's
	// password for ntfy each time it renders.
	if err := k.writeAlertingFiles(st); err != nil {
		return err
	}
	if err := k.renderLogStore(st, reload); err != nil {
		return err
	}
	if err := k.writeGrafanaEnv(st); err != nil {
		return err
	}
	return k.writeBridgeEnv(st)
}

// renderLogStore writes deevnet-log-user's inputs and has it render vmauth's
// configuration, so the users on this Pi are the users Deevnet would write
// for the same tenant.
func (k *kit) renderLogStore(st state, reload bool) error {
	usersDir := filepath.Join(k.logDir(), "users.d")
	authDir := filepath.Join(k.logDir(), "auth")
	for _, d := range []string{usersDir, authDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	base := map[string]string{
		"_comment":       "tenant2backend - the half of the store's users the image owns",
		"backend":        "http://127.0.0.1:9428/",
		"operator_token": st.OperatorToken,
		"bridge_token":   st.BridgeStoreToken,
		"metrics_insert": metricsInsertURL,
		"metrics_select": metricsSelectURL,
	}
	if err := writeJSON(filepath.Join(k.logDir(), "base.json"), base, 0o600); err != nil {
		return err
	}
	users := map[string]any{
		"version": 1, "tenant": st.Tenant, "index": st.Index,
		"ingest_token": st.IngestToken, "read_token": st.ReadToken,
	}
	if err := writeJSON(filepath.Join(usersDir, st.Tenant+".json"), users, 0o600); err != nil {
		return err
	}
	// vmauth runs as the store's user and reads what the renderer writes, so
	// the renderer runs as that user too.
	for _, p := range []string{k.logDir(), usersDir, authDir, filepath.Join(k.logDir(), "base.json"), filepath.Join(usersDir, st.Tenant+".json")} {
		if err := k.chown(p, storeUser, storeUser); err != nil {
			return err
		}
	}
	if k.noExec {
		return nil
	}
	argv := []string{"runuser", "-u", storeUser, "--", "/usr/local/bin/deevnet-log-user", "--render"}
	if !reload {
		argv = append(argv, "--no-reload")
	}
	return runCmd(argv...)
}

func (k *kit) writeBridgeEnv(st state) error {
	env := fmt.Sprintf(`# tenant2backend - generated; the log bridge's environment
DEEVNET_BRIDGE_BROKER_URL=ssl://%s:%d
DEEVNET_BRIDGE_BROKER_USERNAME=%s
DEEVNET_BRIDGE_BROKER_PASSWORD=%s
DEEVNET_BRIDGE_BROKER_CA_FILE=%s
DEEVNET_BRIDGE_STORE_URL=https://%s:%d
DEEVNET_BRIDGE_STORE_TOKEN=%s
DEEVNET_BRIDGE_STORE_CA_FILE=%s
`, st.name("mqtt"), brokerPort, bridgeUser, st.BridgePassword, k.caFileOnHost(), st.name("logs"), logPort, st.BridgeStoreToken, k.caFileOnHost())
	return writeFile(k.bridgeEnv(), []byte(env), 0o600)
}

// caFileOnHost is the CA's path as the services see it, which in tests is not
// where the test wrote it.
func (k *kit) caFileOnHost() string { return "/etc/backend/tls/ca.pem" }

// --- env, export, status ----------------------------------------------------------------

// host is the name the app dials. mDNS gives every Pi <hostname>.local with no
// DNS to run.
func host() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		h = "raspberrypi"
	}
	return h + ".local"
}

func (k *kit) cmdEnv(w io.Writer, args []string) error {
	rest, creds, err := k.appFlags("env", args)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("env takes no arguments but --app and --password-file")
	}
	st, err := k.loadState()
	if err != nil {
		return err
	}
	caName, _, err := k.exportCA(st)
	if err != nil {
		return err
	}
	bl, err := k.bucketEnv(st, host(), creds.Buckets)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, kitEnvCA(st, host(), creds, caName)+bl)
	return err
}

// kitEnv is the app's whole view of this Pi. The names are the tenant guide's;
// the same file built from Terraform outputs points the same app at Deevnet.
func kitEnv(st state, h string, app appCreds) string {
	return kitEnvCA(st, h, app, st.caExportName())
}

// kitEnvCA is kitEnv with the CA file export writes beside it, which between
// pki init and pki switch is the trust bundle.
func kitEnvCA(st state, h string, app appCreds, caName string) string {
	return fmt.Sprintf(`# tenant2backend - tenant %s on %s
# The same names, filled from terraform outputs, point this app at Deevnet.
DEEVNET_TENANT=%s
MQTT_HOST=%s
MQTT_PORT=%d
MQTT_CA_FILE=%s
LOG_ENDPOINT=https://%s:%d
LOG_INGEST_TOKEN=%s
LOG_READ_TOKEN=%s
LOG_SELECT_HEADER=X-Deevnet-Partition
LOG_DEVICE_PARTITION=%d-2
METRICS_ENDPOINT=https://%s:%d
`, st.Tenant, h, st.Tenant, st.appHost("mqtt", h), brokerPort, caName, st.appHost("logs", h), logPort,
		st.IngestToken, st.ReadToken, st.Index, st.appHost("metrics", h), metricsPort) + appEnv(app) +
		dashboardEnv(st, st.appHost("grafana", h)) + notifyEnv(st, h) + s3Env(st, h, caName)
}

func (k *kit) cmdExport(args []string) error {
	// The directory first, then the flags: flag parsing stops at the first
	// non-flag, and "export DIR --app ..." is how people will type it.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return fmt.Errorf("export DIR [--app NAME --password-file FILE] [--bucket NAME[:KEY]]...")
	}
	dir := args[0]
	rest, creds, err := k.appFlags("export", args[1:])
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("export takes one directory")
	}
	st, err := k.loadState()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caName, ca, err := k.exportCA(st)
	if err != nil {
		return err
	}
	envPath, caPath := filepath.Join(dir, "kit.env"), filepath.Join(dir, caName)
	bl, err := k.bucketEnv(st, host(), creds.Buckets)
	if err != nil {
		return err
	}
	if err := writeFile(envPath, []byte(kitEnvCA(st, host(), creds, caName)+bl), 0o600); err != nil {
		return err
	}
	if err := writeFile(caPath, ca, 0o644); err != nil {
		return err
	}
	// Run under sudo, the files would otherwise belong to root in the
	// owner's own home.
	if uid, gid := os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID"); uid != "" && gid != "" {
		u, _ := strconv.Atoi(uid)
		g, _ := strconv.Atoi(gid)
		for _, p := range []string{dir, envPath, caPath} {
			if err := os.Chown(p, u, g); err != nil {
				return err
			}
		}
	}
	fmt.Printf("wrote %s and %s\n", envPath, caPath)
	return nil
}

func (k *kit) cmdStatus() error {
	st, err := k.loadState()
	if err != nil {
		return err
	}
	h := host()
	pki := "the card's own CA"
	switch {
	case st.deevnet():
		pki = "the Deevnet Root (a Deevnet Pi)"
	case st.owner():
		pki = "your own root (" + st.OwnerOrg + ")"
	}
	fmt.Printf("tenant   %s (index %d); trusts %s\n", st.Tenant, st.Index, pki)
	if !st.owner() && k.ownerReady() {
		fmt.Printf("         your own CA is ready: export hands out %s; pki switch once every device holds it\n", trustBundleName)
	}
	fmt.Printf("broker   mqtts://%s:%d\n", st.appHost("mqtt", h), brokerPort)
	fmt.Printf("logs     https://%s:%d  (device logs: X-Deevnet-Partition: %d-2)\n", st.appHost("logs", h), logPort, st.Index)
	fmt.Printf("metrics  https://%s:%d  (the log tokens)\n", st.appHost("metrics", h), metricsPort)
	if st.DashboardOrg > 0 {
		fmt.Printf("grafana  https://%s:%d  (login %s; organisation %d)\n", st.appHost("grafana", h), dashboardPort, st.Tenant, st.DashboardOrg)
	} else {
		fmt.Printf("grafana  https://%s:%d  (not set up yet: systemctl status backend-dashboards)\n", st.appHost("grafana", h), dashboardPort)
	}
	fmt.Println()
	bad := 0
	for _, u := range units {
		out, _ := exec.Command("systemctl", "is-active", u).Output()
		s := strings.TrimSpace(string(out))
		switch {
		case s == "active":
		case unitDisabled(u):
			s = "off (disabled)"
		default:
			bad++
		}
		fmt.Printf("  %-20s %s\n", u, s)
	}
	groups, err := k.loadAlerts()
	if err != nil {
		return err
	}
	fmt.Printf("alerts   %s  (%d rule group(s); tenant2backend notify for the phone)\n", notifyURL(st, h), len(groups))
	accts, err := k.loadAccounts()
	if err != nil {
		return err
	}
	fmt.Printf("\n%d broker account(s); tenant2backend account list\n", len(accts))
	fmt.Printf("selftest %s\n", k.lastSelftest())
	// Not a failure of the services, but a device refuses the certificate -
	// and says only "TLS error".
	warn, err := k.certWarning(st)
	if err != nil {
		return err
	}
	if warn != "" {
		fmt.Printf("\n%s\n", warn)
	}
	if bad > 0 {
		return fmt.Errorf("%d service(s) not active", bad)
	}
	return nil
}

// --- helpers --------------------------------------------------------------------------

// unitDisabled reports a unit the owner turned off, such as Grafana or the
// metrics store on a 512 MB Pi: off by choice, not failed.
func unitDisabled(u string) bool {
	out, _ := exec.Command("systemctl", "is-enabled", u).Output()
	s := strings.TrimSpace(string(out))
	return s == "disabled" || s == "masked"
}

// restartOn restarts the units given, leaving out any the owner turned off: a
// restart would start one again, and a masked one would refuse it.
func restartOn(us ...string) error {
	on := []string{}
	for _, u := range us {
		if !unitDisabled(u) {
			on = append(on, u)
		}
	}
	if len(on) == 0 {
		return nil
	}
	return runCmd(append([]string{"systemctl", "restart"}, on...)...)
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'), mode)
}

// writeFile writes through a temporary file and renames, so a service that
// reloads mid-write reads the old file or the new one, never half of one.
func writeFile(path string, body []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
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

// chown hands a file to a service's user. A user the image should have
// created and did not is an error: the service would fail to read the file,
// later and less clearly.
func (k *kit) chown(path, owner, group string) error {
	if k.noOwner {
		return nil
	}
	uid, gid := 0, 0
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return fmt.Errorf("user %s: %w", owner, err)
		}
		uid, _ = strconv.Atoi(u.Uid)
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return fmt.Errorf("group %s: %w", group, err)
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	return os.Chown(path, uid, gid)
}

// runCmd is a variable so a test can see what would run.
var runCmd = func(argv ...string) error {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(argv[:min(len(argv), 5)], " "), err)
	}
	return nil
}
