#ifndef CORE_MQTT_CONFIG_H
#define CORE_MQTT_CONFIG_H

// Minimal config for CZ-TAW1B
#define MQTT_STATE_ARRAY_MAX_COUNT      (10U)
#define MQTT_MAX_CONNACK_RECEIVE_RETRY_COUNT  (2U)
#define MQTT_SERIALIZER_BUFFER_SIZE     (512U)

// Use custom assert
#define MQTT_ASSERT( expression )

#endif
