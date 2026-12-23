#ifndef CAG_H
#define CAG_H

#include <windows.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum cag_result {
    CAG_OK              = 0,
    CAG_ERR_INVALID_ARG = 1,
    CAG_ERR_NOT_FOUND   = 2,
    CAG_ERR_OUT_OF_MEMORY = 3,
    CAG_ERR_ALREADY_EXISTS = 4,
    CAG_ERR_NOT_IMPLEMENTED = 5,
    CAG_ERR_HOOK        = 6,
    CAG_ERR_LOAD        = 7,
    CAG_ERR_IO          = 8,
    CAG_ERR_TOO_SMALL   = 9
} cag_result;

void cag_log(const char *fmt, ...);

/* Caller frees with free(). */
wchar_t *cag_utf8_to_wide_dup(const char *utf8);
char *cag_wide_to_utf8_dup(const wchar_t *wide);

#ifdef __cplusplus
}
#endif

#endif /* CAG_H */
