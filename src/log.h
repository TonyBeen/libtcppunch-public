#ifndef TCPPUNCH_LOG_H
#define TCPPUNCH_LOG_H
#include "tcppunch/tcppunch.h"
#ifdef __cplusplus
extern "C" {
#endif
void tcppunch_log_write(tcppunch_context_t* ctx, tcppunch_log_level_t level, const char* format, ...);
#ifdef __cplusplus
}
#endif
#define TCPPUNCH_LOG(ctx, level, ...) tcppunch_log_write(ctx, level, __VA_ARGS__)
#endif
