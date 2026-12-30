package osquery_test

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/grofers/osquery/v2"
)

func TestSearchTimeout(t *testing.T) {
	tests := []struct {
		name    string
		timeout time.Duration
		want    string
	}{
		{"zero", 0, "0s"},
		{"one nanosecond", time.Nanosecond, "1nanos"},
		{"sub-microsecond", 1500 * time.Nanosecond, "1500nanos"},
		{"one microsecond", time.Microsecond, "1micros"},
		{"sub-millisecond", 250 * time.Microsecond, "250micros"},
		{"one millisecond", time.Millisecond, "1ms"},
		{"200 milliseconds", 200 * time.Millisecond, "200ms"},
		{"499 milliseconds", 499 * time.Millisecond, "499ms"},
		{"500 milliseconds", 500 * time.Millisecond, "500ms"},
		{"just below one second", time.Second - time.Nanosecond, "999999999nanos"},
		{"one second", time.Second, "1s"},
		{"fractional seconds", 1500 * time.Millisecond, "1500ms"},
		{"mixed precision", 2*time.Second + 3*time.Microsecond, "2000003micros"},
		{"twenty seconds", 20 * time.Second, "20s"},
		{"minutes", 2 * time.Minute, "120s"},
		{"negative one second", -time.Second, "-1s"},
		{"negative fractional second", -1500 * time.Millisecond, "-1500ms"},
		{"maximum duration", time.Duration(math.MaxInt64), "9223372036854775807nanos"},
		{"minimum duration", time.Duration(math.MinInt64), "-9223372036854775808nanos"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := osquery.Search().Timeout(tt.timeout)
			if got := req.Map()["timeout"]; got != tt.want {
				t.Errorf("Map()[timeout] = %#v, want %#v", got, tt.want)
			}

			data, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]interface{}
			if err := json.Unmarshal(data, &body); err != nil {
				t.Fatal(err)
			}
			got, ok := body["timeout"].(string)
			if !ok || got != tt.want {
				t.Fatalf("JSON timeout = %#v, want %#v", body["timeout"], tt.want)
			}
			if parsed := parseOpenSearchTimeout(t, got); parsed != tt.timeout {
				t.Errorf("encoded timeout %q represents %v, want %v", got, parsed, tt.timeout)
			}
		})
	}
}

func TestSearchTimeoutOmittedAndReplaced(t *testing.T) {
	if _, ok := osquery.Search().Map()["timeout"]; ok {
		t.Fatal("timeout should be omitted when unset")
	}

	req := osquery.Search().Timeout(3 * time.Second).Timeout(250 * time.Millisecond)
	if got := req.Map()["timeout"]; got != "250ms" {
		t.Errorf("replaced timeout = %#v, want %#v", got, "250ms")
	}
	req.Timeout(0)
	if got := req.Map()["timeout"]; got != "0s" {
		t.Errorf("zero timeout = %#v, want %#v", got, "0s")
	}
}

// parseOpenSearchTimeout decodes the integer time units accepted by OpenSearch.
func parseOpenSearchTimeout(t *testing.T, value string) time.Duration {
	t.Helper()
	units := []struct {
		suffix string
		unit   time.Duration
	}{
		{"nanos", time.Nanosecond},
		{"micros", time.Microsecond},
		{"ms", time.Millisecond},
		{"s", time.Second},
	}
	for _, u := range units {
		if strings.HasSuffix(value, u.suffix) {
			n, err := strconv.ParseInt(strings.TrimSuffix(value, u.suffix), 10, 64)
			if err != nil {
				t.Fatalf("timeout %q does not contain an integer value: %v", value, err)
			}
			return time.Duration(n) * u.unit
		}
	}
	t.Fatalf("timeout %q has an unsupported unit", value)
	return 0
}
