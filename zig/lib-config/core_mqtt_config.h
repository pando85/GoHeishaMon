/* coreMQTT build configuration for the GoHeishaMon Zig daemon.
 *
 * coreMQTT includes this file as `core_mqtt_config.h` from
 * core_mqtt_config_defaults.h unless MQTT_DO_NOT_USE_CUSTOM_CONFIG is defined,
 * so its directory goes on the include path in build.zig.
 *
 * Version: FreeRTOS/coreMQTT v2.1.1, which serialises MQTT 3.1.1 — the same
 * protocol level the Go daemon speaks through Eclipse Paho. Newer coreMQTT
 * releases (v4, v5) emit MQTT 5 packets only, and a broker older than
 * mosquitto 2.0 (2020) refuses those, so a drop-in replacement for the Go
 * binary has to stay on 3.1.1.
 *
 * The daemon uses the serializer API (MQTT_Serialize*, MQTT_Deserialize*) and
 * not the blocking agent and process-loop context: the daemon's event loop owns
 * the socket and may not wait on the broker.
 */
#ifndef CORE_MQTT_CONFIG_H
#define CORE_MQTT_CONFIG_H

/* Maximum number of QoS 1 and QoS 2 publish states the library tracks in
 * `core_mqtt_state.c`. The daemon keeps at most one unacknowledged QoS 1 publish
 * and a few inbound QoS 2 handshakes at a time, so ten is generous. */
#define MQTT_STATE_ARRAY_MAX_COUNT              ( 10U )

/* How many times the library will re-read a CONNACK before giving up. */
#define MQTT_MAX_CONNACK_RECEIVE_RETRY_COUNT    ( 2U )

/* Largest number of topic filters in one SUBSCRIBE. The daemon subscribes to its
 * command topics in a single packet; see `mqtt.MAX_SUBSCRIPTIONS`, which is the
 * Zig-side copy of this bound. */
#define MQTT_SUB_UNSUB_MAX_VECTORS              ( 16U )

#endif /* CORE_MQTT_CONFIG_H */
