package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// A check whose service the owner turned off is shown as off: it neither
// passes nor fails, and it is not run.
func TestRunChecksSkipsWhatIsTurnedOff(t *testing.T) {
	ran := map[string]bool{}
	mk := func(name string, needs []string, err error) check {
		return check{name: name, needs: needs, run: func() error { ran[name] = true; return err }}
	}
	checks := []check{
		mk("broker", []string{"mosquitto"}, nil),
		mk("ntfy", []string{"ntfy"}, errors.New("would fail")),
		mk("metrics", metricsUnits, errors.New("would fail")),
		mk("log bridge", nil, nil),
	}
	off := func(us []string) string {
		for _, u := range us {
			if u == "ntfy" || u == "vmselect" {
				return u
			}
		}
		return ""
	}
	var out bytes.Buffer
	res := runChecks(&out, checks, off)

	if res.Passed != 2 || len(res.Failed) != 0 || len(res.Skipped) != 2 {
		t.Fatalf("passed %d, failed %v, skipped %v; want 2, none, 2", res.Passed, res.Failed, res.Skipped)
	}
	if ran["ntfy"] || ran["metrics"] {
		t.Fatalf("a turned-off check ran: %v", ran)
	}
	if !strings.Contains(out.String(), "ntfy is turned off") || !strings.Contains(out.String(), "vmselect is turned off") {
		t.Fatalf("output does not name the unit turned off:\n%s", out.String())
	}
}

// A check whose service is on still fails as before.
func TestRunChecksStillFails(t *testing.T) {
	checks := []check{{name: "ntfy", needs: []string{"ntfy"}, run: func() error { return errors.New("refused") }}}
	res := runChecks(&bytes.Buffer{}, checks, func([]string) string { return "" })
	if len(res.Failed) != 1 || res.Passed != 0 || len(res.Skipped) != 0 {
		t.Fatalf("got %+v, want one failure", res)
	}
}
