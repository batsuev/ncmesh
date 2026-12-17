/* A C runtime just large enough to run test_mesh.c as WebAssembly under
   tests/wasm_run.mjs. Rust supplies these functions in the real build. */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mesh_test_write(const char *text, size_t len);
_Noreturn void mesh_test_exit(int code);

FILE *const stderr = 0;

static void print(const char *format, va_list args)
{
    for (; *format; format++) {
        char digits[12];
        size_t at = sizeof digits;
        if (*format != '%') {
            mesh_test_write(format, 1);
            continue;
        }
        if (*++format == 's') {
            const char *s = va_arg(args, const char *);
            mesh_test_write(s, strlen(s));
            continue;
        }
        /* The tests print only nonnegative integers. */
        unsigned value = va_arg(args, unsigned);
        do {
            digits[--at] = (char)('0' + value % 10);
            value /= 10;
        } while (value != 0);
        mesh_test_write(digits + at, sizeof digits - at);
    }
}

int printf(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    print(format, args);
    va_end(args);
    return 0;
}

int fprintf(FILE *file, const char *format, ...)
{
    va_list args;
    (void)file;
    va_start(args, format);
    print(format, args);
    va_end(args);
    return 0;
}

void exit(int code) { mesh_test_exit(code); }

void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else {
        while (n-- != 0) d[n] = s[n];
    }
    return dst;
}

void *memcpy(void *restrict dst, const void *restrict src, size_t n)
{
    return memmove(dst, src, n);
}

void *memset(void *dst, int c, size_t n)
{
    uint8_t *d = dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

int memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    for (size_t i = 0; i < n; i++) {
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    }
    return 0;
}

size_t strlen(const char *s)
{
    size_t n = 0;
    while (s[n]) n++;
    return n;
}
