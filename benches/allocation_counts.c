// Optional GNU linker instrumentation only. Keep these counters out of timing runs.
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

extern void *__real_malloc(size_t);
extern void *__real_calloc(size_t, size_t);
extern void *__real_realloc(void *, size_t);

static _Atomic size_t allocations, reallocations;

void *__wrap_malloc(size_t n) {
    allocations++;
    return __real_malloc(n);
}

void *__wrap_calloc(size_t count, size_t n) {
    allocations++;
    return __real_calloc(count, n);
}

void *__wrap_realloc(void *p, size_t n) {
    reallocations++;
    return __real_realloc(p, n);
}

__attribute__((destructor)) static void summary(void) {
    fprintf(stderr, "malloc/calloc %zu realloc %zu\n", allocations, reallocations);
}
