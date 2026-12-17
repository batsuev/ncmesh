/* The few libc declarations the C core and AWS-LC need on
   wasm32-unknown-unknown, which has no C library. Rust's compiler_builtins
   defines the memory functions. */
#ifndef MESH_WASM_STRING_H
#define MESH_WASM_STRING_H
#include <stddef.h>
void *memcpy(void *restrict dst, const void *restrict src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
void *memchr(const void *s, int c, size_t n);
int strcmp(const char *a, const char *b);
#endif
