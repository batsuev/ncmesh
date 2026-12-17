#ifndef MESH_WASM_TIME_H
#define MESH_WASM_TIME_H
typedef long long time_t;
struct tm;
struct timeval {
    time_t tv_sec;
    long tv_usec;
};
#endif
