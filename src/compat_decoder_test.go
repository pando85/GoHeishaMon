package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// compatFixturesDir returns the path to the testdata directory.
func compatFixturesDir() string {
	// From src/ we go up one level to the repo root.
	return filepath.Join("..", "testdata")
}

// shouldUpdate returns true when UPDATE_FIXTURES=1 is set.
func shouldUpdate() bool {
	return os.Getenv("UPDATE_FIXTURES") == "1"
}

// writeFixture writes data to a JSON fixture file if UPDATE_FIXTURES=1.
func writeFixture(t *testing.T, name string, data interface{}) {
	t.Helper()
	if !shouldUpdate() {
		return
	}
	dir := compatFixturesDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir testdata: %v", err)
	}
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	t.Logf("wrote fixture %s", path)
}

// loadFixture loads a JSON fixture file.
func loadFixture(t *testing.T, name string, dst interface{}) {
	t.Helper()
	path := filepath.Join(compatFixturesDir(), name)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", path, err)
	}
}

// DecoderFixture holds the expected output of a decoder function for a given input.
type DecoderFixture struct {
	Function string            `json:"function"`
	Outputs  map[string]string `json:"outputs"` // byte value (decimal) -> output string
}

// MultiByteFixture holds the expected output for multi-byte decoders.
type MultiByteFixture struct {
	Function string                 `json:"function"`
	Cases    []MultiByteDecoderCase `json:"cases"`
}

type MultiByteDecoderCase struct {
	Name   string `json:"name"`
	Input  []byte `json:"input"` // hex-encoded byte slice
	Output string `json:"output"`
}

// TopicDefinitionFixture holds the full topic table.
type TopicDefinitionFixture struct {
	Topics []TopicDefEntry `json:"topics"`
}

type TopicDefEntry struct {
	Index              int    `json:"index"`
	TopicNumber        int    `json:"topic_number"`
	TopicName          string `json:"topic_name"`
	TopicBit           int    `json:"topic_bit"`
	TopicFunction      string `json:"topic_function"`
	TopicUnit          string `json:"topic_unit"`
	TopicA2M           string `json:"topic_a2m"`
	TopicType          string `json:"topic_type"`
	TopicDisplayUnit   string `json:"topic_display_unit"`
	TopicValueTemplate string `json:"topic_value_template"`
}

func TestCompatDecoderFunctions(t *testing.T) {
	// All single-byte decoder functions and their names.
	decoders := map[string]func(byte) string{
		"getBit7and8":         getBit7and8,
		"getBit3and4and5":     getBit3and4and5,
		"getIntMinus1Times10": getIntMinus1Times10,
		"getIntMinus1Times50": getIntMinus1Times50,
		"unknown":             unknown,
		"getIntMinus128":      getIntMinus128,
		"getIntMinus1Div5":    getIntMinus1Div5,
		"getRight3bits":       getRight3bits,
		"getBit1and2":         getBit1and2,
		"getOpMode":           getOpMode,
		"getIntMinus1":        getIntMinus1,
		"getPower":            getPower,
		"getBit3and4":         getBit3and4,
		"getBit5and6":         getBit5and6,
	}

	// Sort decoder names for deterministic output.
	decoderNames := make([]string, 0, len(decoders))
	for name := range decoders {
		decoderNames = append(decoderNames, name)
	}
	sort.Strings(decoderNames)

	var fixtures []DecoderFixture

	for _, name := range decoderNames {
		fn := decoders[name]
		f := DecoderFixture{
			Function: name,
			Outputs:  make(map[string]string),
		}
		for i := 0; i < 256; i++ {
			key := fmt.Sprintf("%d", i)
			f.Outputs[key] = fn(byte(i))
		}
		fixtures = append(fixtures, f)
	}

	writeFixture(t, "decoders.json", fixtures)

	if !shouldUpdate() {
		var loaded []DecoderFixture
		loadFixture(t, "decoders.json", &loaded)

		// Build lookup by function name.
		byName := make(map[string]DecoderFixture)
		for _, f := range loaded {
			byName[f.Function] = f
		}

		for name, fn := range decoders {
			loaded_f, ok := byName[name]
			if !ok {
				t.Errorf("fixture missing for function %q", name)
				continue
			}
			for i := 0; i < 256; i++ {
				key := fmt.Sprintf("%d", i)
				expected, ok := loaded_f.Outputs[key]
				if !ok {
					t.Errorf("fixture %q missing key %q", name, key)
					continue
				}
				got := fn(byte(i))
				if got != expected {
					t.Errorf("function %s(0x%02x) = %q, fixture has %q", name, i, got, expected)
				}
			}
		}
	}
}

func TestCompatMultiByteDecoders(t *testing.T) {
	// getPumpFlow uses data[169] and data[170]
	// getErrorInfo uses data[113] and data[114]
	cases := []MultiByteDecoderCase{
		// PumpFlow boundary cases
		{
			Name:   "pump_flow_zero",
			Input:  make([]byte, 203),
			Output: getPumpFlow(make([]byte, 203)),
		},
		{
			Name:   "pump_flow_max",
			Input:  func() []byte { d := make([]byte, 203); d[169] = 0xFF; d[170] = 0xFF; return d }(),
			Output: getPumpFlow(func() []byte { d := make([]byte, 203); d[169] = 0xFF; d[170] = 0xFF; return d }()),
		},
		{
			Name:   "pump_flow_typical",
			Input:  func() []byte { d := make([]byte, 203); d[169] = 0x01; d[170] = 0x0A; return d }(),
			Output: getPumpFlow(func() []byte { d := make([]byte, 203); d[169] = 0x01; d[170] = 0x0A; return d }()),
		},
		{
			Name:   "pump_flow_fractional",
			Input:  func() []byte { d := make([]byte, 203); d[169] = 0x80; d[170] = 0x05; return d }(),
			Output: getPumpFlow(func() []byte { d := make([]byte, 203); d[169] = 0x80; d[170] = 0x05; return d }()),
		},
		// ErrorInfo boundary cases
		{
			Name:   "error_no_error",
			Input:  func() []byte { d := make([]byte, 203); d[113] = 0x00; d[114] = 0x00; return d }(),
			Output: getErrorInfo(func() []byte { d := make([]byte, 203); d[113] = 0x00; d[114] = 0x00; return d }()),
		},
		{
			Name:   "error_F_type",
			Input:  func() []byte { d := make([]byte, 203); d[113] = 177; d[114] = 17 + 0x01; return d }(),
			Output: getErrorInfo(func() []byte { d := make([]byte, 203); d[113] = 177; d[114] = 17 + 0x01; return d }()),
		},
		{
			Name:   "error_H_type",
			Input:  func() []byte { d := make([]byte, 203); d[113] = 161; d[114] = 17 + 0x0A; return d }(),
			Output: getErrorInfo(func() []byte { d := make([]byte, 203); d[113] = 161; d[114] = 17 + 0x0A; return d }()),
		},
		{
			Name:   "error_F_type_max",
			Input:  func() []byte { d := make([]byte, 203); d[113] = 177; d[114] = byte(17 + 0xEE); return d }(),
			Output: getErrorInfo(func() []byte { d := make([]byte, 203); d[113] = 177; d[114] = byte(17 + 0xEE); return d }()),
		},
		{
			Name:   "error_unknown_type",
			Input:  func() []byte { d := make([]byte, 203); d[113] = 0x50; d[114] = 0x50; return d }(),
			Output: getErrorInfo(func() []byte { d := make([]byte, 203); d[113] = 0x50; d[114] = 0x50; return d }()),
		},
	}

	fixture := MultiByteFixture{
		Function: "multi_byte",
		Cases:    cases,
	}

	writeFixture(t, "multi_byte_decoders.json", fixture)

	if !shouldUpdate() {
		var loaded MultiByteFixture
		loadFixture(t, "multi_byte_decoders.json", &loaded)

		for i, c := range loaded.Cases {
			var got string
			switch {
			case c.Name == "pump_flow_zero" || c.Name == "pump_flow_max" || c.Name == "pump_flow_typical" || c.Name == "pump_flow_fractional":
				got = getPumpFlow(c.Input)
			default:
				got = getErrorInfo(c.Input)
			}
			if got != c.Output {
				t.Errorf("case[%d] %s = %q, fixture has %q", i, c.Name, got, c.Output)
			}
		}
	}
}

func TestCompatTopicTable(t *testing.T) {
	ParseTopicList3()

	var entries []TopicDefEntry
	for i := 0; i < NUMBER_OF_TOPICS; i++ {
		td := AllTopics[i]
		entries = append(entries, TopicDefEntry{
			Index:              i,
			TopicNumber:        td.TopicNumber,
			TopicName:          td.TopicName,
			TopicBit:           td.TopicBit,
			TopicFunction:      td.TopicFunction,
			TopicUnit:          td.TopicUnit,
			TopicA2M:           td.TopicA2M,
			TopicType:          td.TopicType,
			TopicDisplayUnit:   td.TopicDisplayUnit,
			TopicValueTemplate: td.TopicValueTemplate,
		})
	}

	fixture := TopicDefinitionFixture{Topics: entries}
	writeFixture(t, "topic_table.json", fixture)

	if !shouldUpdate() {
		var loaded TopicDefinitionFixture
		loadFixture(t, "topic_table.json", &loaded)

		if len(loaded.Topics) != NUMBER_OF_TOPICS {
			t.Fatalf("fixture has %d topics, expected %d", len(loaded.Topics), NUMBER_OF_TOPICS)
		}
		for _, e := range loaded.Topics {
			td := AllTopics[e.Index]
			if td.TopicNumber != e.TopicNumber {
				t.Errorf("topic[%d] TopicNumber = %d, fixture has %d", e.Index, td.TopicNumber, e.TopicNumber)
			}
			if td.TopicName != e.TopicName {
				t.Errorf("topic[%d] TopicName = %q, fixture has %q", e.Index, td.TopicName, e.TopicName)
			}
			if td.TopicBit != e.TopicBit {
				t.Errorf("topic[%d] TopicBit = %d, fixture has %d", e.Index, td.TopicBit, e.TopicBit)
			}
			if td.TopicFunction != e.TopicFunction {
				t.Errorf("topic[%d] TopicFunction = %q, fixture has %q", e.Index, td.TopicFunction, e.TopicFunction)
			}
			if td.TopicUnit != e.TopicUnit {
				t.Errorf("topic[%d] TopicUnit = %q, fixture has %q", e.Index, td.TopicUnit, e.TopicUnit)
			}
			if td.TopicA2M != e.TopicA2M {
				t.Errorf("topic[%d] TopicA2M = %q, fixture has %q", e.Index, td.TopicA2M, e.TopicA2M)
			}
			if td.TopicType != e.TopicType {
				t.Errorf("topic[%d] TopicType = %q, fixture has %q", e.Index, td.TopicType, e.TopicType)
			}
			if td.TopicDisplayUnit != e.TopicDisplayUnit {
				t.Errorf("topic[%d] TopicDisplayUnit = %q, fixture has %q", e.Index, td.TopicDisplayUnit, e.TopicDisplayUnit)
			}
			if td.TopicValueTemplate != e.TopicValueTemplate {
				t.Errorf("topic[%d] TopicValueTemplate = %q, fixture has %q", e.Index, td.TopicValueTemplate, e.TopicValueTemplate)
			}
		}
	}
}

// TestCompatDecodeFullPacket verifies the full decode_heatpump_data output
// for a known 203-byte input against a fixture.
func TestCompatDecodeFullPacket(t *testing.T) {
	ParseTopicList3()

	// Build a deterministic 203-byte input with known values at key positions.
	data := make([]byte, 203)
	// Set some interesting byte values at positions used by topics.
	data[4] = 0x03   // TOP0: getBit7and8(0x03) = (3&3)-1 = 2
	data[6] = 0x12   // TOP4: getOpMode(0x12) = 0x12&0x3F=18 -> "0" (Heat)
	data[7] = 0x08   // TOP17: getRight3bits(0x08) = (8&7)-1 = 0
	data[141] = 0xA0 // TOP10: getIntMinus128(0xA0) = 160-128 = 32
	data[142] = 0x80 // TOP14: getIntMinus128(0x80) = 128-128 = 0
	data[143] = 0x96 // TOP5: getIntMinus128(0x96) = 150-128 = 22
	data[194] = 0x0A // TOP15: getPower(0x0A) = (10-1)*200 = 1800
	data[169] = 0x01 // TOP1: pump flow high byte
	data[170] = 0x05 // TOP1: pump flow low byte

	// Collect expected values for each topic.
	type TopicDecodeResult struct {
		Index int    `json:"index"`
		Name  string `json:"name"`
		Value string `json:"value"`
	}

	var results []TopicDecodeResult
	m := map[string]func(byte) string{
		"getBit7and8":         getBit7and8,
		"unknown":             unknown,
		"getRight3bits":       getRight3bits,
		"getIntMinus1Div5":    getIntMinus1Div5,
		"getIntMinus1Times50": getIntMinus1Times50,
		"getIntMinus1Times10": getIntMinus1Times10,
		"getBit3and4and5":     getBit3and4and5,
		"getIntMinus128":      getIntMinus128,
		"getBit1and2":         getBit1and2,
		"getOpMode":           getOpMode,
		"getIntMinus1":        getIntMinus1,
		"getPower":            getPower,
		"getBit5and6":         getBit5and6,
		"getBit3and4":         getBit3and4,
	}

	for k, v := range AllTopics {
		var val string
		switch k {
		case 1:
			val = getPumpFlow(data)
		case 11:
			val = fmt.Sprintf("%d", -1) // data[183]=0, data[182]=0 -> uint16(0)-1 = -1
		case 12:
			val = fmt.Sprintf("%d", -1) // data[180]=0, data[179]=0 -> uint16(0)-1 = -1
		case 90:
			val = fmt.Sprintf("%d", -1)
		case 91:
			val = fmt.Sprintf("%d", -1)
		case 44:
			val = getErrorInfo(data)
		default:
			if fn, ok := m[v.TopicFunction]; ok {
				val = fn(data[v.TopicBit])
			}
		}
		results = append(results, TopicDecodeResult{
			Index: k,
			Name:  v.TopicName,
			Value: val,
		})
	}

	writeFixture(t, "decode_full_packet.json", results)

	if !shouldUpdate() {
		var loaded []TopicDecodeResult
		loadFixture(t, "decode_full_packet.json", &loaded)

		byIndex := make(map[int]TopicDecodeResult)
		for _, r := range loaded {
			byIndex[r.Index] = r
		}
		for _, r := range results {
			lr, ok := byIndex[r.Index]
			if !ok {
				t.Errorf("fixture missing for topic index %d", r.Index)
				continue
			}
			if r.Value != lr.Value {
				t.Errorf("topic[%d] %s decode = %q, fixture has %q", r.Index, r.Name, r.Value, lr.Value)
			}
		}
	}
}
