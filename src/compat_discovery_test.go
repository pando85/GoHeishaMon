package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// DiscoveryFixture captures the HA discovery JSON for each entity.
type DiscoveryFixture struct {
	Sensors  []SensorDiscoveryEntry `json:"sensors"`
	Switches []SwitchDiscoveryEntry `json:"switches"`
}

type SensorDiscoveryEntry struct {
	Index   int             `json:"index"`
	Topic   string          `json:"topic"`   // the MQTT discovery topic
	Payload json.RawMessage `json:"payload"` // the JSON config payload
}

type SwitchDiscoveryEntry struct {
	Key     string          `json:"key"`     // the SwitchTopics map key
	Topic   string          `json:"topic"`   // the MQTT discovery topic
	Payload json.RawMessage `json:"payload"` // the JSON config payload
}

func TestCompatHADiscovery(t *testing.T) {
	ParseTopicList3()

	// Set up config for deterministic discovery output.
	savedConfig := config
	defer func() { config = savedConfig }()
	config.MqttLogin = "testuser"
	config.Mqtt_topic_base = "panasonic_heat_pump/main"
	config.Mqtt_set_base = "panasonic_heat_pump/commands"

	// Build switch topics the same way startsub does.
	SwitchTopics = make(map[string]AutoDiscoverStruct)
	buildSwitchTopics()

	var sensors []SensorDiscoveryEntry
	for k, v := range AllTopics {
		var m AutoDiscoverStruct
		m.UID = fmt.Sprintf("Aquarea-%s-%d", config.MqttLogin, k)
		topicType := v.TopicType
		if topicType == "" {
			topicType = "sensor"
		}
		m.ValueTemplate = v.TopicValueTemplate
		m.UnitOfM = v.TopicDisplayUnit

		if topicType == "binary_sensor" {
			m.UnitOfM = ""
			m.PayloadOn = "1"
			m.PayloadOff = "0"
			m.ValueTemplate = `{{ value }}`
		}
		if v.TopicDisplayUnit == "°C" {
			m.DeviceClass = "temperature"
		}
		if v.TopicDisplayUnit == "W" {
			m.DeviceClass = "power"
		}
		m.StateTopic = fmt.Sprintf("%s/%s", config.Mqtt_topic_base, v.TopicName)
		m.Name = fmt.Sprintf("TEST-%s", v.TopicName)

		payload, err := json.Marshal(m)
		if err != nil {
			t.Fatalf("marshal sensor[%d]: %v", k, err)
		}
		discTopic := fmt.Sprintf("%s/%s/%s/config", config.Mqtt_topic_base, topicType, strings.ReplaceAll(m.Name, " ", "_"))

		sensors = append(sensors, SensorDiscoveryEntry{
			Index:   k,
			Topic:   discTopic,
			Payload: payload,
		})
	}

	// Sort switch keys for deterministic output.
	switchKeys := make([]string, 0, len(SwitchTopics))
	for key := range SwitchTopics {
		switchKeys = append(switchKeys, key)
	}
	sort.Strings(switchKeys)

	var switches []SwitchDiscoveryEntry
	for _, key := range switchKeys {
		vs := SwitchTopics[key]
		if vs.ValueTemplate == "" {
			vs.PayloadOff = "0"
			vs.PayloadOn = "1"
		}
		vs.Optimistic = "true"
		payload, err := json.Marshal(vs)
		if err != nil {
			t.Fatalf("marshal switch %q: %v", key, err)
		}
		discTopic := fmt.Sprintf("%s/%s/%s/config", config.Mqtt_topic_base, "switch", strings.ReplaceAll(vs.Name, " ", "_"))
		switches = append(switches, SwitchDiscoveryEntry{
			Key:     key,
			Topic:   discTopic,
			Payload: payload,
		})
	}

	fixture := DiscoveryFixture{Sensors: sensors, Switches: switches}
	writeFixture(t, "ha_discovery.json", fixture)

	if !shouldUpdate() {
		var loaded DiscoveryFixture
		loadFixture(t, "ha_discovery.json", &loaded)

		// Compare sensors by index.
		sensorByIndex := make(map[int]SensorDiscoveryEntry)
		for _, s := range loaded.Sensors {
			sensorByIndex[s.Index] = s
		}
		// Normalize JSON for comparison (compact form).
		compact := func(raw json.RawMessage) string {
			var v interface{}
			if err := json.Unmarshal(raw, &v); err != nil {
				return string(raw)
			}
			b, _ := json.Marshal(v)
			return string(b)
		}

		for _, s := range sensors {
			ls, ok := sensorByIndex[s.Index]
			if !ok {
				t.Errorf("fixture missing sensor index %d", s.Index)
				continue
			}
			if ls.Topic != s.Topic {
				t.Errorf("sensor[%d] topic = %q, fixture has %q", s.Index, s.Topic, ls.Topic)
			}
			if compact(ls.Payload) != compact(s.Payload) {
				t.Errorf("sensor[%d] payload mismatch:\n  got:  %s\n  want: %s", s.Index, compact(s.Payload), compact(ls.Payload))
			}
		}

		// Compare switches by key.
		switchByKey := make(map[string]SwitchDiscoveryEntry)
		for _, sw := range loaded.Switches {
			switchByKey[sw.Key] = sw
		}
		for _, sw := range switches {
			lsw, ok := switchByKey[sw.Key]
			if !ok {
				t.Errorf("fixture missing switch key %q", sw.Key)
				continue
			}
			if lsw.Topic != sw.Topic {
				t.Errorf("switch %q topic = %q, fixture has %q", sw.Key, sw.Topic, lsw.Topic)
			}
			if compact(lsw.Payload) != compact(sw.Payload) {
				t.Errorf("switch %q payload mismatch:\n  got:  %s\n  want: %s", sw.Key, compact(sw.Payload), compact(lsw.Payload))
			}
		}
	}
}

// buildSwitchTopics replicates the switch topic creation from startsub
// without requiring an MQTT client.
func buildSwitchTopics() {
	MakeSwitchTopic("SetHeatpump", "Heatpump_State")
	MakeSwitchTopic("SetForceDHW", "Force_DHW_State")
	MakeSwitchTopic("SetForceDefrost", "Defrosting_State")
	MakeSwitchTopic("SetForceSterilization", "Sterilization_State")
	MakeSwitchTopic("SetHolidayMode", "Holiday_Mode_State")

	// Powerful mode switches (30, 60, 90 min)
	var t AutoDiscoverStruct
	t.Name = "TEST-SetPowerfulMode-30min"
	t.CommandTopic = config.Mqtt_set_base + "/SetPowerfulMode"
	t.StateTopic = config.Mqtt_topic_base + "/Powerful_Mode_Time"
	t.UID = fmt.Sprintf("Aquarea-%s-%s", config.MqttLogin, t.Name)
	t.PayloadOn = "1"
	t.StateON = "on"
	t.StateOff = "off"
	t.ValueTemplate = `{%- if value == "1" -%} on {%- else -%} off {%- endif -%}`
	SwitchTopics["SetPowerfulMode1"] = t

	t = AutoDiscoverStruct{}
	t.Name = "TEST-SetPowerfulMode-60min"
	t.CommandTopic = config.Mqtt_set_base + "/SetPowerfulMode"
	t.StateTopic = config.Mqtt_topic_base + "/Powerful_Mode_Time"
	t.UID = fmt.Sprintf("Aquarea-%s-%s", config.MqttLogin, t.Name)
	t.PayloadOn = "2"
	t.StateON = "on"
	t.StateOff = "off"
	t.ValueTemplate = `{%- if value == "2" -%} on {%- else -%} off {%- endif -%}`
	SwitchTopics["SetPowerfulMode2"] = t

	t = AutoDiscoverStruct{}
	t.Name = "TEST-SetPowerfulMode-90min"
	t.CommandTopic = config.Mqtt_set_base + "/SetPowerfulMode"
	t.StateTopic = config.Mqtt_topic_base + "/Powerful_Mode_Time"
	t.UID = fmt.Sprintf("Aquarea-%s-%s", config.MqttLogin, t.Name)
	t.PayloadOn = "3"
	t.StateON = "on"
	t.StateOff = "off"
	t.ValueTemplate = `{%- if value == "3" -%} on {%- else -%} off {%- endif -%}`
	SwitchTopics["SetPowerfulMode3"] = t
}
