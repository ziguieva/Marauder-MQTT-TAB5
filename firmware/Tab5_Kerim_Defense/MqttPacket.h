#pragma once
#include <Arduino.h>

struct MqttPacket {
  uint8_t header = 0;
  uint32_t length = 0;
  uint8_t data[1024];
};
