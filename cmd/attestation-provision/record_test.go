package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/eclipse-xfsc/facis-zero-trust-demonstrator/internal/atls/provision"
)

const recordImage = "registry.invalid/atls-gateway@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// record prints a record the contract accepts, whose value is the template hash render writes into
// expected.json: TRAIN and cmcd hold one computation.
func TestRecordMatchesContractAndExpected(t *testing.T) {
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	out, err := stdoutOf(t, func() error {
		return record([]string{"--zone", zoneA, "--component", "atls-gateway", "--image", recordImage,
			"--identity", "spiffe://zone-a/gateway", "--commit", "3394cbd4"}, at)
	})
	if err != nil {
		t.Fatal(err)
	}
	sch, err := jsonschema.NewCompiler().Compile("../../docs/contracts/measurement-record.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(doc); err != nil {
		t.Fatalf("record does not match the contract: %v\n%s", err, out)
	}

	var got struct {
		Component, Zone, ServiceTypeIdentifier, Image string
		Measurement                                   struct{ Type, Value string }
		Publication                                   string
		Source                                        struct{ Commit, ProducedAt string }
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	z, err := provision.Load(zoneA)
	if err != nil {
		t.Fatal(err)
	}
	exp, err := expectedOf(z)
	if err != nil {
		t.Fatal(err)
	}
	if got.Measurement.Value != exp.Components["atls-gateway"] || got.Zone != "zone-a" || got.Component != "atls-gateway" ||
		got.Image != recordImage || got.ServiceTypeIdentifier != "spiffe://zone-a/gateway" ||
		got.Source.Commit != "3394cbd4" || got.Source.ProducedAt != "2026-12-02T10:00:00Z" {
		t.Fatalf("record %+v, expected template hash %s", got, exp.Components["atls-gateway"])
	}
}

// Each record is for one publication: a new UUID each time, or the one the caller gives.
func TestRecordPublication(t *testing.T) {
	of := func(args ...string) string {
		t.Helper()
		out, err := stdoutOf(t, func() error {
			return record(append([]string{"--zone", zoneA, "--component", "atls-gateway", "--image", recordImage,
				"--identity", "spiffe://zone-a/gateway", "--commit", "3394cbd4"}, args...), time.Now())
		})
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ Publication string }
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		return got.Publication
	}
	if a, b := of(), of(); !publicationRef.MatchString(a) || a[14] != '4' || a == b {
		t.Errorf("two records for publications %q and %q, not two random UUIDs", a, b)
	}
	const given = "0b54a0c5-6bb4-4f0e-9d3f-4e2f9f1c7a10"
	if got := of("--publication", given); got != given {
		t.Errorf("the record is for publication %q, not the one given", got)
	}
}

// record refuses what the contract or the zone file would refuse, before printing anything.
func TestRecordRefuses(t *testing.T) {
	base := map[string]string{"--zone": zoneA, "--component": "atls-gateway", "--image": recordImage,
		"--identity": "spiffe://zone-a/gateway", "--commit": "3394cbd4", "--publication": "0b54a0c5-6bb4-4f0e-9d3f-4e2f9f1c7a10"}
	for name, change := range map[string][2]string{
		"image by tag":      {"--image", "registry.invalid/atls-gateway:v1"},
		"short digest":      {"--image", "registry.invalid/atls-gateway@sha256:0123"},
		"commit not hex":    {"--commit", "main"},
		"unknown component": {"--component", "cmcd"},
		"missing identity":  {"--identity", ""},
		"publication":       {"--publication", "latest"},
	} {
		var args []string
		for k, v := range base {
			if k == change[0] {
				v = change[1]
			}
			args = append(args, k, v)
		}
		out, err := stdoutOf(t, func() error { return record(args, time.Now()) })
		if err == nil || out != "" {
			t.Errorf("%s: err %v, printed %q", name, err, out)
		}
	}
}

// A zone file may name a zone with a leading digit (a DNS label); the record contract may not, so
// record refuses rather than print a record the publisher rejects.
func TestRecordRefusesDigitLeadingZone(t *testing.T) {
	raw, err := os.ReadFile(zoneA)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["zone"] = "1zone"
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "zone.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := provision.Load(file); err != nil {
		t.Fatalf("the zone file itself should load: %v", err)
	}
	out, err := stdoutOf(t, func() error {
		return record([]string{"--zone", file, "--component", "atls-gateway", "--image", recordImage,
			"--identity", "spiffe://zone-a/gateway", "--commit", "3394cbd4"}, time.Now())
	})
	if err == nil || out != "" {
		t.Fatalf("err %v, printed %q", err, out)
	}
}
