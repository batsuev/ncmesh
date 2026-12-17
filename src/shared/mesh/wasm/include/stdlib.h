#ifndef MESH_WASM_STDLIB_H
#define MESH_WASM_STDLIB_H
#include <stddef.h>
_Noreturn static inline void abort(void) { __builtin_trap(); }
_Noreturn void exit(int code);
void *malloc(size_t n);
void *calloc(size_t count, size_t n);
void *realloc(void *p, size_t n);
void free(void *p);
#endif
