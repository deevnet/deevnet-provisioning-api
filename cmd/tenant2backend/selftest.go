package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/deevnet/deevnet-provisioning-api/internal/backend/grafana"
)

// selftest proves the card works end to end, the way an app and a device will
// use it: over TLS against the card's CA, with the tenant's own tokens and
// login. It is run by its own unit on every boot, and by hand with
// `sudo tenant2backend selftest`.
//
// It leaves two log lines behind, one in the device partition and one in the
// app partition, each saying it came from the self-test. They age out with
// retention like any other line. The broker account it uses is created and
// removed again.

// The throwaway broker account. Its device name is also the last topic level,
// so the line it publishes lands under that device.
const selftestAccount = "kit-selftest"

// How long a line may take to travel device -> broker -> bridge -> store.
const selftestArrival = 45 * time.Second

func (k *kit) selftestFile() string { return k.p("/var/lib/backend/selftest.json") }

type selftestResult struct {
	At      time.Time `json:"at"`
	Passed  int       `json:"passed"`
	Failed  []string  `json:"failed"`
	Skipped []string  `json:"skipped,omitempty"`
}

// A check may name the units it needs. When the owner has turned any of them
// off, as on a small Pi or a card whose own app holds a port, the check is
// shown as off and is neither passed nor failed.
type check struct {
	name  string
	run   func() error
	needs []string
}

// The units each group of checks needs.
var (
	metricsUnits = []string{"vmstorage", "vminsert", "vmselect"}
	grafanaUnits = []string{"grafana"}
)

// offUnit returns the first unit in us the owner has turned off, or "".
func offUnit(us []string) string {
	for _, u := range us {
		if unitDisabled(u) {
			return u
		}
	}
	return ""
}

func (k *kit) cmdSelftest() error {
	st, err := k.loadState()
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(k.caFile())
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	hc := &http.Client{Timeout: 15 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	marker := "selftest-" + mustHex(6)
	logBase := fmt.Sprintf("https://%s:%d", st.name("logs"), logPort)

	var checks []check
	for _, u := range units {
		u := u
		checks = append(checks, check{name: "service " + u, needs: []string{u}, run: func() error {
			out, _ := exec.Command("systemctl", "is-active", u).Output()
			if s := strings.TrimSpace(string(out)); s != "active" {
				return fmt.Errorf("%s", s)
			}
			return nil
		}})
	}
	for _, p := range []struct {
		what, svc, unit string
		port            int
	}{{"broker", "mqtt", "mosquitto", brokerPort}, {"log store", "logs", "vmauth", logPort},
		{"grafana", "grafana", "grafana", dashboardPort}, {"ntfy", "ntfy", "ntfy", ntfyPort}} {
		p := p
		checks = append(checks, check{name: fmt.Sprintf("TLS %s :%d", p.what, p.port), needs: []string{p.unit}, run: func() error {
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
				fmt.Sprintf("127.0.0.1:%d", p.port), &tls.Config{RootCAs: pool, ServerName: st.name(p.svc)})
			if err != nil {
				return err
			}
			return c.Close()
		}})
	}
	checks = append(checks,
		check{name: "log bridge subscribed", run: func() error {
			resp, err := http.Get("http://127.0.0.1:9099/healthz")
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("healthz %d: the bridge has no working subscription", resp.StatusCode)
			}
			return nil
		}},
		check{name: "device log: MQTT -> bridge -> store", run: func() error {
			return k.selftestDeviceLog(st, hc, logBase, marker)
		}},
		check{name: "app log: ingest token -> store", run: func() error {
			body := fmt.Sprintf(`{"_msg":"tenant2backend selftest %s-app","source":"backend-selftest"}`, marker)
			req, _ := http.NewRequest(http.MethodPost, logBase+"/insert/jsonline", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+st.IngestToken)
			req.Header.Set("Content-Type", "application/stream+json")
			resp, err := hc.Do(req)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("ingest answered %d", resp.StatusCode)
			}
			return waitForLine(hc, logBase, st.ReadToken, fmt.Sprintf("%d-0", st.Index), marker+"-app")
		}},
		check{name: "metrics: ingest token -> store -> read token", needs: metricsUnits, run: func() error {
			return selftestMetrics(hc, fmt.Sprintf("https://%s:%d", st.name("metrics"), metricsPort), st, marker)
		}},
		check{name: "metrics: another tenant's partition refused", needs: metricsUnits, run: func() error {
			other := st.Index + 1
			req, _ := http.NewRequest(http.MethodPost,
				fmt.Sprintf("https://%s:%d/insert/%d:0/prometheus/api/v1/import/prometheus", st.name("metrics"), metricsPort, other),
				strings.NewReader("deevnet_kit_selftest 1\n"))
			req.Header.Set("Authorization", "Bearer "+st.IngestToken)
			resp, err := hc.Do(req)
			if err != nil {
				return err
			}
			resp.Body.Close()
			if resp.StatusCode < 300 {
				return fmt.Errorf("a write to partition %d:0 answered %d", other, resp.StatusCode)
			}
			return nil
		}},
		check{name: "grafana: tenant login, Editor in its own organisation", needs: grafanaUnits, run: func() error {
			var orgs []struct {
				OrgID int    `json:"orgId"`
				Role  string `json:"role"`
			}
			if err := grafanaGet(hc, st, "/api/user/orgs", &orgs); err != nil {
				return err
			}
			if len(orgs) != 1 || orgs[0].OrgID != st.DashboardOrg || orgs[0].Role != grafana.TenantRole {
				return fmt.Errorf("organisations %+v, want only %d as %s", orgs, st.DashboardOrg, grafana.TenantRole)
			}
			return nil
		}},
		check{name: "grafana: data sources and the starter dashboard", needs: grafanaUnits, run: func() error {
			for _, ds := range append(append([]grafana.DataSource{}, grafana.DataSources...), grafana.MetricsDataSources...) {
				if err := grafanaGet(hc, st, "/api/datasources/uid/"+ds.UID, nil); err != nil {
					return fmt.Errorf("%s: %w", ds.UID, err)
				}
			}
			return grafanaGet(hc, st, "/api/dashboards/uid/"+starterUID, nil)
		}},
		check{name: "grafana: device log readable through Grafana", needs: grafanaUnits, run: func() error {
			q := map[string]any{"from": "now-1h", "to": "now", "queries": []map[string]any{{
				"refId": "A", "datasource": map[string]string{"uid": "deevnet-logs-devices"},
				"expr": fmt.Sprintf("%q", marker+"-device"), "queryType": "instant", "maxLines": 5,
			}}}
			var out struct {
				Results map[string]struct {
					Frames []struct {
						Data struct {
							Values []json.RawMessage `json:"values"`
						} `json:"data"`
					} `json:"frames"`
				} `json:"results"`
			}
			if err := grafanaPost(hc, st, "/api/ds/query", q, &out); err != nil {
				return err
			}
			for _, f := range out.Results["A"].Frames {
				if len(f.Data.Values) > 1 && strings.Contains(string(f.Data.Values[1]), marker) {
					return nil
				}
			}
			return errors.New("the self-test's device line did not come back through Grafana")
		}},
	)

	checks = append(checks, k.selftestAlerting(st, hc, marker)...)
	// The bucket store runs once a bucket exists (CHG-0073).
	if bs, err := k.loadBuckets(); err == nil && len(bs) > 0 {
		checks = append(checks, check{name: fmt.Sprintf("TLS bucket store :%d", s3Port), run: func() error {
			c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
				fmt.Sprintf("127.0.0.1:%d", s3Port), &tls.Config{RootCAs: pool, ServerName: st.name("s3")})
			if err != nil {
				return err
			}
			return c.Close()
		}})
	}

	fmt.Printf("tenant2backend selftest - tenant %s (index %d)\n\n", st.Tenant, st.Index)
	res := runChecks(os.Stdout, checks, offUnit)
	if warn, err := k.certWarning(st); err == nil && warn != "" {
		fmt.Printf("\n  warn  %s\n", warn)
	}
	if err := os.MkdirAll(filepath.Dir(k.selftestFile()), 0o755); err == nil {
		_ = writeJSON(k.selftestFile(), res, 0o644)
	}
	fmt.Println()
	if len(res.Failed) > 0 {
		return fmt.Errorf("%d of %d checks failed", len(res.Failed), len(checks)-len(res.Skipped))
	}
	if len(res.Skipped) > 0 {
		fmt.Printf("all %d checks passed; %d off with their services\n", res.Passed, len(res.Skipped))
		return nil
	}
	fmt.Printf("all %d checks passed\n", len(checks))
	return nil
}

// runChecks runs each check and prints its line. off names the first unit a
// check needs that is turned off; such a check is skipped, not failed.
func runChecks(w io.Writer, checks []check, off func([]string) string) selftestResult {
	res := selftestResult{At: time.Now().UTC(), Failed: []string{}}
	for _, c := range checks {
		if u := off(c.needs); u != "" {
			fmt.Fprintf(w, "  off   %-52s %s is turned off\n", c.name, u)
			res.Skipped = append(res.Skipped, c.name)
			continue
		}
		if err := c.run(); err != nil {
			fmt.Fprintf(w, "  FAIL  %-52s %v\n", c.name, err)
			res.Failed = append(res.Failed, c.name)
			continue
		}
		fmt.Fprintf(w, "  ok    %s\n", c.name)
		res.Passed++
	}
	return res
}

// selftestDeviceLog publishes one line as a device would - through a real
// broker account confined to its own log topic - and waits for the bridge to
// carry it into the device partition.
func (k *kit) selftestDeviceLog(st state, hc *http.Client, logBase, marker string) error {
	if _, err := os.Stat(k.accountFile(selftestAccount)); err == nil {
		if err := k.accountRemove(selftestAccount); err != nil { // left by a run that died
			return err
		}
	}
	pw := mustHex(16)
	if err := k.quiet(func() error {
		return k.accountAdd([]string{selftestAccount, "--device", selftestAccount,
			"--publish", "log/" + selftestAccount, "--password", pw})
	}); err != nil {
		return fmt.Errorf("creating the throwaway account: %w", err)
	}
	defer func() { _ = k.quiet(func() error { return k.accountRemove(selftestAccount) }) }()

	// _msg, not msg: LogsQL's phrase filter reads _msg, and the bridge fills
	// _msg only when the payload has none.
	msg := fmt.Sprintf(`{"_msg":"tenant2backend selftest %s-device"}`, marker)
	topic := fmt.Sprintf("%s/log/%s", st.Tenant, selftestAccount)
	var last error
	// Mosquitto reloads its password file on the signal the account write
	// sends, which takes a moment: a publish straight after can be refused.
	for i := 0; i < 5; i++ {
		out, err := exec.Command("mosquitto_pub", "-h", st.name("mqtt"), "-p", fmt.Sprint(brokerPort),
			"--cafile", k.caFile(), "-u", username(st, selftestAccount), "-P", pw,
			"-i", "backend-selftest", "-q", "1", "-t", topic, "-m", msg).CombinedOutput()
		if err == nil {
			last = nil
			break
		}
		last = fmt.Errorf("mosquitto_pub: %v: %s", err, strings.TrimSpace(string(out)))
		time.Sleep(2 * time.Second)
	}
	if last != nil {
		return last
	}
	return waitForLine(hc, logBase, st.ReadToken, fmt.Sprintf("%d-2", st.Index), marker+"-device")
}

// waitForLine reads a partition with the tenant's read token until a line
// carrying the phrase arrives.
func waitForLine(hc *http.Client, base, token, partition, phrase string) error {
	deadline := time.Now().Add(selftestArrival)
	for {
		req, _ := http.NewRequest(http.MethodGet,
			base+"/select/logsql/query?query="+url.QueryEscape(fmt.Sprintf("%q", phrase)), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set(grafana.PartitionHeader, partition)
		resp, err := hc.Do(req)
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && bytes.Contains(b, []byte(phrase)) {
				return nil
			}
			if resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("query answered %d", resp.StatusCode)
			}
		}
		if time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("the line did not reach partition %s within %s", partition, selftestArrival)
		}
		time.Sleep(2 * time.Second)
	}
}

func grafanaGet(hc *http.Client, st state, path string, out any) error {
	return grafanaCall(hc, st, http.MethodGet, path, nil, out)
}

func grafanaPost(hc *http.Client, st state, path string, in, out any) error {
	return grafanaCall(hc, st, http.MethodPost, path, in, out)
}

// grafanaCall is a call as the TENANT's login, not the admin: the self-test
// proves what the tenant can do.
func grafanaCall(hc *http.Client, st state, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, dashboardURL(st.name("grafana"))+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(st.Tenant+":"+st.DashboardPassword)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s answered %d", method, path, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// quiet runs fn with stdout discarded: the account commands print for a
// person, and the self-test's output is its own report.
func (k *kit) quiet(fn func() error) error {
	saved := os.Stdout
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return fn()
	}
	os.Stdout = devnull
	defer func() { os.Stdout = saved; devnull.Close() }()
	return fn()
}

func mustHex(n int) string {
	h, err := randomHex(n)
	if err != nil {
		panic(err)
	}
	return h
}

// lastSelftest is the one-line summary status prints.
func (k *kit) lastSelftest() string {
	b, err := os.ReadFile(k.selftestFile())
	if err != nil {
		return "not run yet: sudo tenant2backend selftest"
	}
	var r selftestResult
	if json.Unmarshal(b, &r) != nil {
		return "unreadable result: sudo tenant2backend selftest"
	}
	when := r.At.Local().Format("2006-01-02 15:04")
	if len(r.Failed) == 0 {
		if len(r.Skipped) > 0 {
			return fmt.Sprintf("passed (%d checks; %d off with their services) at %s", r.Passed, len(r.Skipped), when)
		}
		return fmt.Sprintf("passed (%d checks) at %s", r.Passed, when)
	}
	return fmt.Sprintf("FAILED %d at %s: %s - sudo tenant2backend selftest", len(r.Failed), when, strings.Join(r.Failed, "; "))
}
