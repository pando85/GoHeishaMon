package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
)

// ConfigFixture captures the parsed config for a given TOML input.
type ConfigFixture struct {
	Name   string `json:"name"`
	Config Config `json:"config"`
}

func TestCompatConfigDefaults(t *testing.T) {
	// Parse an empty TOML to get zero-value defaults.
	var cfg Config
	_, err := toml.Decode("", &cfg)
	if err != nil {
		t.Fatalf("decode empty toml: %v", err)
	}

	fixture := ConfigFixture{Name: "empty_defaults", Config: cfg}
	writeFixture(t, "config_empty.json", fixture)

	if !shouldUpdate() {
		var loaded ConfigFixture
		loadFixture(t, "config_empty.json", &loaded)
		compareConfig(t, "empty_defaults", loaded.Config, cfg)
	}
}

func TestCompatConfigFull(t *testing.T) {
	// Parse the sample config file.
	samplePath := filepath.Join("..", "goheishamon.toml.sample")
	data, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatalf("read sample config: %v", err)
	}

	var cfg Config
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		t.Fatalf("decode sample config: %v", err)
	}

	fixture := ConfigFixture{Name: "full_sample", Config: cfg}
	writeFixture(t, "config_full.json", fixture)

	if !shouldUpdate() {
		var loaded ConfigFixture
		loadFixture(t, "config_full.json", &loaded)
		compareConfig(t, "full_sample", loaded.Config, cfg)
	}
}

func TestCompatConfigUnknownKeys(t *testing.T) {
	// TOML with unknown keys should parse without error (BurntSushi ignores them).
	tomlContent := `
Readonly = true
Device = "/dev/ttyUSB0"
LogLevel = "debug"
ReadInterval = 5
MqttServer = "192.168.1.100"
MqttPort = "8883"
MqttLogin = "mqttuser"
MqttPass = "mqttpass"
Mqtt_topic_base = "heatpump/main"
Mqtt_set_base = "heatpump/set"
UnknownKey = "should be ignored"
AnotherUnknown = 42
`
	var cfg Config
	meta, err := toml.Decode(tomlContent, &cfg)
	if err != nil {
		t.Fatalf("decode toml with unknown keys: %v", err)
	}

	type UnknownKeyResult struct {
		UndecodedKeys []string `json:"undecoded_keys"`
		Config        Config   `json:"config"`
	}

	undecoded := make([]string, len(meta.Undecoded()))
	for i, k := range meta.Undecoded() {
		undecoded[i] = k.String()
	}
	result := UnknownKeyResult{
		UndecodedKeys: undecoded,
		Config:        cfg,
	}

	writeFixture(t, "config_unknown_keys.json", result)

	if !shouldUpdate() {
		var loaded UnknownKeyResult
		loadFixture(t, "config_unknown_keys.json", &loaded)

		// Compare undecoded keys.
		if len(loaded.UndecodedKeys) != len(result.UndecodedKeys) {
			t.Errorf("undecoded keys count = %d, fixture has %d", len(result.UndecodedKeys), len(loaded.UndecodedKeys))
		}
		compareConfig(t, "unknown_keys", loaded.Config, cfg)
	}
}

func compareConfig(t *testing.T, name string, a, b Config) {
	t.Helper()
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	if string(ab) != string(bb) {
		t.Errorf("config %s mismatch:\n  got:  %s\n  want: %s", name, string(bb), string(ab))
	}
}

// The Zig collector and the LED scanner are tested against these same readings
// (issue #93): a backslash escapes only in basic strings.
func TestLiteralStringBackslash(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{`MqttPass = 'C:\'`, `C:\`},
		{`MqttPass = 'C:\' # a comment`, `C:\`},
		{`MqttPass = '''C:\'''`, `C:\`},
		{`MqttPass = "a\"b"`, `a"b`},
	} {
		var cfg Config
		if _, err := toml.Decode(c.line+"\n", &cfg); err != nil {
			t.Errorf("decode %s: %v", c.line, err)
		} else if cfg.MqttPass != c.want {
			t.Errorf("decode %s: got %q, want %q", c.line, cfg.MqttPass, c.want)
		}
	}
	for _, line := range []string{`MqttPass = 'a\'b'`, `MqttPass = "C:\"`} {
		var cfg Config
		if _, err := toml.Decode(line+"\n", &cfg); err == nil {
			t.Errorf("decode %s: accepted as %q", line, cfg.MqttPass)
		}
	}
}
