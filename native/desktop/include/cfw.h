#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// Both callbacks live for the process lifetime. Copy the borrowed event
// before returning. An accepted task must be executed exactly once on the UI thread.
typedef bool (*cfw_notify)(const uint8_t *data, size_t length);
typedef bool (*cfw_schedule)(void (*run)(uintptr_t), uintptr_t context);
bool cfw_start(cfw_notify notify, cfw_schedule schedule);
// A false result means the request was never accepted. IDs are per process.
bool cfw_call(uint64_t request_id, const uint8_t *data, size_t length);
#ifdef __cplusplus
}
#endif
