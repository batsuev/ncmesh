#ifndef MESH_WASM_STDIO_H
#define MESH_WASM_STDIO_H
typedef struct mesh_wasm_file FILE;
/* Defined only for the C tests, in tests/wasm_host.c. */
extern FILE *const stderr;
int printf(const char *format, ...);
int fprintf(FILE *file, const char *format, ...);
#endif
