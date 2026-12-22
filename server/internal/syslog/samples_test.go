package syslog

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Sample lines from real devices, sanitised, each with the fields it must decode to.
// Contributors add a file under testdata/samples (see docs/syslog-samples.md); every
// sample is a regression test for its decoder.
type sample struct {
	Name       string            `json:"name"`
	Line       string            `json:"line"`
	Parser     string            `json:"parser,omitempty"` // a bound parser; "" = auto-detect
	Kind       string            `json:"kind"`
	Recognised bool              `json:"recognised"`
	Fields     map[string]string `json:"fields"`
}

type sampleFile struct {
	Vendor  string   `json:"vendor"`
	Product string   `json:"product"`
	Source  string   `json:"source"` // firmware version or where the line came from
	Samples []sample `json:"samples"`
}

// flatten turns a decoded event into dotted ECS keys with string values.
func flatten(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flatten(key, vv, out)
		}
	case []any:
		parts := make([]string, 0, len(x))
		for _, vv := range x {
			parts = append(parts, fmt.Sprint(vv))
		}
		out[prefix] = strings.Join(parts, ",")
	case float64:
		out[prefix] = strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%f", x), "0"), ".")
	default:
		out[prefix] = fmt.Sprint(x)
	}
}

func TestSamples(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "samples", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sample files: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var sf sampleFile
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&sf); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if sf.Vendor == "" || len(sf.Samples) == 0 {
			t.Fatalf("%s: vendor and at least one sample are required", f)
		}
		for i, s := range sf.Samples {
			name := fmt.Sprintf("%s/%d %s", filepath.Base(f), i, s.Name)
			t.Run(name, func(t *testing.T) {
				m, err := ParseIn(s.Line, now, time.UTC)
				if err != nil {
					t.Fatalf("parse: %v", err)
				}
				ev, kind, recognised := DecodeFor(m, s.Parser)
				if kind != s.Kind || recognised != s.Recognised {
					t.Fatalf("kind %q recognised %v, want %q %v", kind, recognised, s.Kind, s.Recognised)
				}
				b, _ := json.Marshal(ev)
				var obj map[string]any
				if err := json.Unmarshal(b, &obj); err != nil {
					t.Fatal(err)
				}
				got := map[string]string{}
				flatten("", obj, got)
				for k, want := range s.Fields {
					if got[k] != want {
						t.Errorf("%s = %q, want %q", k, got[k], want)
					}
				}
			})
		}
	}
}
