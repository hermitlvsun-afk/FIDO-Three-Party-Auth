#pragma once
#include "fido.h"
bool valid_pin(const char *pin);
bool pin_value(byte out[32], const char *pin);
