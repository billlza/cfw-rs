#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// A search is owned by its native view. All input slices are borrowed UTF-8.
// A null result indicates literal search (empty, invalid or over budget).
// Never match after releasing the handle, or release it more than once.
typedef struct CfwSearch CfwSearch;
CfwSearch *cfw_search_compile(const uint8_t *pattern, size_t length);
bool cfw_search_matches(const CfwSearch *search, const uint8_t *line, size_t length);
void cfw_search_free(CfwSearch *search);

// Call once before loading the platform UI. Installer and maintenance modes
// terminate here, and never create an application or a window.
void cfw_prepare_launch(void);
// Both callbacks live for the process lifetime. Copy the borrowed event
// before returning. An accepted task must be executed exactly once on the UI thread.
typedef bool (*cfw_notify)(const uint8_t *data, size_t length);
typedef bool (*cfw_schedule)(void (*run)(uintptr_t), uintptr_t context);
// Matches StartResult. Only the primary may use cfw_call.
enum { CFW_START_FAILED = 0, CFW_START_PRIMARY = 1, CFW_START_EXISTING = 2 };
uint8_t cfw_start(cfw_notify notify, cfw_schedule schedule);
// A false result means the request was never accepted. IDs are per process.
bool cfw_call(uint64_t request_id, const uint8_t *data, size_t length);
#ifdef __cplusplus
}
#endif
