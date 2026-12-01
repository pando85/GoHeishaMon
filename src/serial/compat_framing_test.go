package serial

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func serialFixturesDir() string {
	return filepath.Join("..", "..", "testdata")
}

func serialShouldUpdate() bool {
	return os.Getenv("UPDATE_FIXTURES") == "1"
}

func serialWriteFixture(t *testing.T, name string, data interface{}) {
	t.Helper()
	if !serialShouldUpdate() {
		return
	}
	dir := serialFixturesDir()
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
}

func serialLoadFixture(t *testing.T, name string, dst interface{}) {
	t.Helper()
	path := filepath.Join(serialFixturesDir(), name)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		t.Fatalf("unmarshal fixture %s: %v", path, err)
	}
}

type FrameFixture struct {
	Name       string `json:"name"`
	HexFrame   string `json:"hex_frame"`
	Length     int    `json:"length"`
	ChecksumOK bool   `json:"checksum_ok"`
}

type ChecksumVectorFixture struct {
	Name     string `json:"name"`
	HexInput string `json:"hex_input"`
	Checksum string `json:"checksum"`
}

type HeaderCheckFixture struct {
	Name          string `json:"name"`
	HexBuffer     string `json:"hex_buffer"`
	ExpectedLen   int    `json:"expected_length"`
	ExpectedValid bool   `json:"expected_valid"`
}

func makeValidFrame(payload []byte) []byte {
	frame := make([]byte, DataMessageLength)
	frame[0] = 0x71
	frame[1] = byte(DataMessageLength - 3)
	frame[2] = 0x01
	frame[3] = 0x10
	copy(frame[4:], payload)
	var sum byte
	for _, b := range frame[:DataMessageLength-1] {
		sum += b
	}
	frame[DataMessageLength-1] = byte((256 - int(sum)) % 256)
	return frame
}

func TestCompatSerialFraming(t *testing.T) {
	var frames []FrameFixture

	f1 := makeValidFrame(make([]byte, 199))
	frames = append(frames, FrameFixture{
		Name: "valid_all_zeros", HexFrame: hex.EncodeToString(f1),
		Length: len(f1), ChecksumOK: isValidReceiveChecksum(f1),
	})

	payload := make([]byte, 199)
	for i := range payload {
		payload[i] = byte(i)
	}
	f2 := makeValidFrame(payload)
	frames = append(frames, FrameFixture{
		Name: "valid_sequential_payload", HexFrame: hex.EncodeToString(f2),
		Length: len(f2), ChecksumOK: isValidReceiveChecksum(f2),
	})

	payloadFF := bytes.Repeat([]byte{0xFF}, 199)
	f3 := makeValidFrame(payloadFF)
	frames = append(frames, FrameFixture{
		Name: "valid_all_ff_payload", HexFrame: hex.EncodeToString(f3),
		Length: len(f3), ChecksumOK: isValidReceiveChecksum(f3),
	})

	f4 := makeValidFrame(make([]byte, 199))
	f4[DataMessageLength-1] ^= 0x01
	frames = append(frames, FrameFixture{
		Name: "invalid_bad_checksum", HexFrame: hex.EncodeToString(f4),
		Length: len(f4), ChecksumOK: isValidReceiveChecksum(f4),
	})

	f5 := makeValidFrame(make([]byte, 199))
	f5[100] ^= 0x01
	frames = append(frames, FrameFixture{
		Name: "invalid_corrupted_data", HexFrame: hex.EncodeToString(f5),
		Length: len(f5), ChecksumOK: isValidReceiveChecksum(f5),
	})

	optFrame := make([]byte, OptionalMessageLength)
	optFrame[0] = 0x71
	optFrame[1] = byte(OptionalMessageLength - 3)
	optFrame[2] = 0x01
	optFrame[3] = 0x50
	var optSum byte
	for _, b := range optFrame[:OptionalMessageLength-1] {
		optSum += b
	}
	optFrame[OptionalMessageLength-1] = byte((256 - int(optSum)) % 256)
	frames = append(frames, FrameFixture{
		Name: "valid_optional_message", HexFrame: hex.EncodeToString(optFrame),
		Length: len(optFrame), ChecksumOK: isValidReceiveChecksum(optFrame),
	})

	serialWriteFixture(t, "serial_frames.json", frames)

	if !serialShouldUpdate() {
		var loaded []FrameFixture
		serialLoadFixture(t, "serial_frames.json", &loaded)
		if len(loaded) != len(frames) {
			t.Fatalf("fixture has %d frames, expected %d", len(loaded), len(frames))
		}
		for i, lf := range loaded {
			frameBytes, _ := hex.DecodeString(lf.HexFrame)
			if len(frameBytes) != lf.Length {
				t.Errorf("frame[%d] %s: length mismatch: hex=%d, field=%d", i, lf.Name, len(frameBytes), lf.Length)
			}
			got := isValidReceiveChecksum(frameBytes)
			if got != lf.ChecksumOK {
				t.Errorf("frame[%d] %s: checksum = %v, fixture has %v", i, lf.Name, got, lf.ChecksumOK)
			}
		}
	}
}

func TestCompatChecksumVectors(t *testing.T) {
	type vec struct {
		name  string
		input []byte
	}
	vectors := []vec{
		{"empty", []byte{}},
		{"single_zero", []byte{0x00}},
		{"single_one", []byte{0x01}},
		{"single_ff", []byte{0xFF}},
		{"header_only", []byte{0xf1, 0x6c, 0x01, 0x10}},
		{"header_with_data", []byte{0xf1, 0x6c, 0x01, 0x10, 0x01}},
		{"all_zeros_10", make([]byte, 10)},
		{"all_ff_10", bytes.Repeat([]byte{0xFF}, 10)},
		{"command_heatpump_off", []byte{0xf1, 0x6c, 0x01, 0x10, 0x01}},
		{"command_heatpump_on", []byte{0xf1, 0x6c, 0x01, 0x10, 0x02}},
		{"command_mode_heat", []byte{0xf1, 0x6c, 0x01, 0x10, 0x00, 0x00, 0x12}},
		{"command_mode_cool", []byte{0xf1, 0x6c, 0x01, 0x10, 0x00, 0x00, 0x13}},
	}

	var fixtures []ChecksumVectorFixture
	for _, v := range vectors {
		chk := calcChecksum(v.input)
		fixtures = append(fixtures, ChecksumVectorFixture{
			Name:     v.name,
			HexInput: hex.EncodeToString(v.input),
			Checksum: hex.EncodeToString([]byte{chk}),
		})
	}

	serialWriteFixture(t, "checksum_vectors.json", fixtures)

	if !serialShouldUpdate() {
		var loaded []ChecksumVectorFixture
		serialLoadFixture(t, "checksum_vectors.json", &loaded)
		if len(loaded) != len(fixtures) {
			t.Fatalf("fixture has %d vectors, expected %d", len(loaded), len(fixtures))
		}
		for i, lf := range loaded {
			input, _ := hex.DecodeString(lf.HexInput)
			got := calcChecksum(input)
			expected, _ := hex.DecodeString(lf.Checksum)
			if got != expected[0] {
				t.Errorf("vector[%d] %s: checksum = 0x%02x, fixture has 0x%02x", i, lf.Name, got, expected[0])
			}
		}
	}
}

func TestCompatHeaderChecks(t *testing.T) {
	cases := []struct {
		name   string
		buffer []byte
	}{
		{"valid_data_header", []byte{0x71, 0xc8, 0x01, 0x10}},
		{"valid_optional_header", []byte{0x71, 0x11, 0x01, 0x50}},
		{"wrong_first_byte", []byte{0x72, 0xc8, 0x01, 0x10}},
		{"wrong_third_byte", []byte{0x71, 0xc8, 0x02, 0x10}},
		{"wrong_fourth_byte", []byte{0x71, 0xc8, 0x01, 0x20}},
		{"too_short_3", []byte{0x71, 0xc8, 0x01}},
		{"too_short_1", []byte{0x71}},
		{"empty", []byte{}},
	}

	var fixtures []HeaderCheckFixture
	for _, c := range cases {
		s := &Comms{}
		s.buffer.Write(c.buffer)
		length, ok := s.checkHeader()
		fixtures = append(fixtures, HeaderCheckFixture{
			Name:          c.name,
			HexBuffer:     hex.EncodeToString(c.buffer),
			ExpectedLen:   length,
			ExpectedValid: ok,
		})
	}

	serialWriteFixture(t, "header_checks.json", fixtures)

	if !serialShouldUpdate() {
		var loaded []HeaderCheckFixture
		serialLoadFixture(t, "header_checks.json", &loaded)
		if len(loaded) != len(fixtures) {
			t.Fatalf("fixture has %d entries, expected %d", len(loaded), len(fixtures))
		}
		for i, lf := range loaded {
			buf, _ := hex.DecodeString(lf.HexBuffer)
			s := &Comms{}
			s.buffer.Write(buf)
			length, ok := s.checkHeader()
			if ok != lf.ExpectedValid {
				t.Errorf("header[%d] %s: valid = %v, fixture has %v", i, lf.Name, ok, lf.ExpectedValid)
			}
			if length != lf.ExpectedLen {
				t.Errorf("header[%d] %s: length = %d, fixture has %d", i, lf.Name, length, lf.ExpectedLen)
			}
		}
	}
}

// TestCompatChecksumRoundtrip verifies that calcChecksum + isValidReceiveChecksum
// are consistent: command + checksum byte always sums to zero.
func TestCompatChecksumRoundtrip(t *testing.T) {
	commands := [][]byte{
		{0xf1, 0x6c, 0x01, 0x10, 0x00},
		{0xf1, 0x6c, 0x01, 0x10, 0x01},
		{0xf1, 0x6c, 0x01, 0x10, 0x02},
		{0xf1, 0x6c, 0x01, 0x10, 0x00, 0x00, 0x12},
		bytes.Repeat([]byte{0xFF}, 110),
		make([]byte, 110),
	}

	type RoundtripFixture struct {
		HexCommand string `json:"hex_command"`
		Checksum   string `json:"checksum"`
		Valid      bool   `json:"valid"`
	}

	var fixtures []RoundtripFixture
	for _, cmd := range commands {
		chk := calcChecksum(cmd)
		packet := append(cmd, chk)
		fixtures = append(fixtures, RoundtripFixture{
			HexCommand: hex.EncodeToString(cmd),
			Checksum:   hex.EncodeToString([]byte{chk}),
			Valid:      isValidReceiveChecksum(packet),
		})
	}

	serialWriteFixture(t, "checksum_roundtrip.json", fixtures)

	if !serialShouldUpdate() {
		var loaded []RoundtripFixture
		serialLoadFixture(t, "checksum_roundtrip.json", &loaded)
		for i, lf := range loaded {
			cmd, _ := hex.DecodeString(lf.HexCommand)
			chkBytes, _ := hex.DecodeString(lf.Checksum)
			got := calcChecksum(cmd)
			if got != chkBytes[0] {
				t.Errorf("roundtrip[%d]: checksum = 0x%02x, fixture has 0x%02x", i, got, chkBytes[0])
			}
			packet := append(cmd, got)
			if isValidReceiveChecksum(packet) != lf.Valid {
				t.Errorf("roundtrip[%d]: valid = %v, fixture has %v", i, isValidReceiveChecksum(packet), lf.Valid)
			}
			if !lf.Valid {
				t.Errorf("roundtrip[%d]: expected valid=true", i)
			}
		}
	}
}
