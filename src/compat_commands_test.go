package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// CommandFixture captures the exact bytes produced by a command handler.
type CommandFixture struct {
	Handler  string `json:"handler"`
	Input    string `json:"input"`     // the MQTT payload string
	HexFrame string `json:"hex_frame"` // hex-encoded 110-byte command frame
}

func TestCompatCommandEncoding(t *testing.T) {
	// Drain any leftover commands from other tests.
	drainQueueForTest()
	defer drainQueueForTest()

	cases := []struct {
		handler string
		payload string
		build   func(payload string) []byte
	}{
		{"HandleSetHeatpump", "0", func(p string) []byte {
			HandleSetHeatpump(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetHeatpump", "1", func(p string) []byte {
			HandleSetHeatpump(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "0", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "1", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "2", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "3", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "4", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "5", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "6", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "7", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "8", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "9", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetOperationMode", "10", func(p string) []byte {
			HandleSetOperationMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetDHWTemp", "45", func(p string) []byte {
			HandleSetDHWTemp(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetDHWTemp", "0", func(p string) []byte {
			HandleSetDHWTemp(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetDHWTemp", "-10", func(p string) []byte {
			HandleSetDHWTemp(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetPowerfulMode", "0", func(p string) []byte {
			HandleSetPowerfulMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetPowerfulMode", "1", func(p string) []byte {
			HandleSetPowerfulMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetPowerfulMode", "3", func(p string) []byte {
			HandleSetPowerfulMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetQuietMode", "0", func(p string) []byte {
			HandleSetQuietMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetQuietMode", "1", func(p string) []byte {
			HandleSetQuietMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetQuietMode", "3", func(p string) []byte {
			HandleSetQuietMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetHolidayMode", "0", func(p string) []byte {
			HandleSetHolidayMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetHolidayMode", "1", func(p string) []byte {
			HandleSetHolidayMode(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetForceDHW", "0", func(p string) []byte {
			HandleSetForceDHW(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetForceDHW", "1", func(p string) []byte {
			HandleSetForceDHW(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetForceDefrost", "0", func(p string) []byte {
			HandleSetForceDefrost(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetForceDefrost", "1", func(p string) []byte {
			HandleSetForceDefrost(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetForceSterilization", "0", func(p string) []byte {
			HandleSetForceSterilization(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetForceSterilization", "1", func(p string) []byte {
			HandleSetForceSterilization(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetZ1HeatRequestTemperature", "25", func(p string) []byte {
			HandleSetZ1HeatRequestTemperature(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetZ1HeatRequestTemperature", "0", func(p string) []byte {
			HandleSetZ1HeatRequestTemperature(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetZ1HeatRequestTemperature", "-5", func(p string) []byte {
			HandleSetZ1HeatRequestTemperature(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetZ1CoolRequestTemperature", "20", func(p string) []byte {
			HandleSetZ1CoolRequestTemperature(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetZ2HeatRequestTemperature", "25", func(p string) []byte {
			HandleSetZ2HeatRequestTemperature(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
		{"HandleSetZ2CoolRequestTemperature", "20", func(p string) []byte {
			HandleSetZ2CoolRequestTemperature(nil, fakeMessage{payload: []byte(p)})
			cmd, _ := nextCommand()
			return cmd
		}},
	}

	var fixtures []CommandFixture
	for _, c := range cases {
		cmd := c.build(c.payload)
		fixtures = append(fixtures, CommandFixture{
			Handler:  c.handler,
			Input:    c.payload,
			HexFrame: hex.EncodeToString(cmd),
		})
	}

	writeFixture(t, "commands.json", fixtures)

	if !shouldUpdate() {
		var loaded []CommandFixture
		loadFixture(t, "commands.json", &loaded)

		if len(loaded) != len(fixtures) {
			t.Fatalf("fixture has %d entries, expected %d", len(loaded), len(fixtures))
		}
		for i, f := range loaded {
			if f.HexFrame != fixtures[i].HexFrame {
				t.Errorf("command[%d] %s(%s) = %s, fixture has %s",
					i, f.Handler, f.Input, fixtures[i].HexFrame, f.HexFrame)
			}
		}
	}
}

// TestCompatSendRawValue verifies that SendRawValue correctly decodes hex
// and queues the resulting bytes.
func TestCompatSendRawValue(t *testing.T) {
	drainQueueForTest()
	defer drainQueueForTest()

	type RawCase struct {
		HexInput  string `json:"hex_input"`
		HexOutput string `json:"hex_output"`
	}

	cases := []RawCase{
		{HexInput: "f16c011000", HexOutput: "f16c011000"},
		{HexInput: "DEADBEEF", HexOutput: "deadbeef"},
		{HexInput: "00", HexOutput: "00"},
	}

	writeFixture(t, "raw_values.json", cases)

	if !shouldUpdate() {
		var loaded []RawCase
		loadFixture(t, "raw_values.json", &loaded)
		for i, c := range loaded {
			drainQueueForTest()
			HandleSendRawValue(nil, fakeMessage{payload: []byte(c.HexInput)})
			cmd, _ := nextCommand()
			got := hex.EncodeToString(cmd)
			if got != c.HexOutput {
				t.Errorf("raw[%d] input=%q got=%s fixture=%s", i, c.HexInput, got, c.HexOutput)
			}
		}
	} else {
		for _, c := range cases {
			drainQueueForTest()
			HandleSendRawValue(nil, fakeMessage{payload: []byte(c.HexInput)})
			cmd, _ := nextCommand()
			c.HexOutput = hex.EncodeToString(cmd)
		}
		// Re-write with computed outputs.
		dir := compatFixturesDir()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		b, err := json.MarshalIndent(cases, "", "  ")
		if err != nil {
			t.Fatalf("marshal raw_values: %v", err)
		}
		path := filepath.Join(dir, "raw_values.json")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
}
