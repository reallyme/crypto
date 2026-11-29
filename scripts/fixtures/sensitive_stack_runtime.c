// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern uint32_t stack_check_input(uint32_t field, uint32_t low, uint32_t high);
extern uint64_t stack_check_control(void);
extern uint64_t stack_check_small(void);
extern uint64_t stack_check_large(void);
extern uint64_t stack_check_small_error(void);
extern uint64_t stack_check_large_error(void);
#if ENABLE_UNWIND
extern uint64_t stack_check_small_unwind(void);
extern uint64_t stack_check_large_unwind(void);
#endif

enum check_status {
    CHECK_OK = 0,
    CHECK_ALLOCATION = 2,
    CHECK_THREAD = 3,
    CHECK_RETENTION = 4,
    CHECK_RESULT = 5,
    CHECK_CONTROL = 6,
    CHECK_IO = 7
};
enum result_kind { RESULT_NORMAL, RESULT_ERROR, RESULT_UNWIND };
enum { FIELD_COUNT = 12, STACK_BYTES = 1024 * 1024 };
static const unsigned char patterns[][8] = {
    {0x17, 0x2b, 0x39, 0x4d, 0x53, 0x67, 0x71, 0x89},
    {0xbd, 0x81, 0x93, 0xe7, 0xf9, 0xcd, 0xdb, 0x23}
};

struct operation {
    uint64_t (*run)(void);
    enum result_kind kind;
};
struct worker_state {
    uint64_t (*run)(void);
    uint64_t result;
    const unsigned char *memory;
    size_t copies;
};

static void *worker(void *argument) {
    struct worker_state *state = argument;
    state->result = state->run();
    // Observe before pthread teardown can overwrite the nearest retired frames.
    // Keep the scan in this already-live caller frame, without another call.
    // Volatile reads inspect the backing bytes rather than cached live locals.
    const volatile unsigned char *content = state->memory;
    size_t count = 0;
    for (size_t offset = 0; offset <= STACK_BYTES - sizeof(patterns[0]); ++offset) {
        for (size_t marker = 0; marker < sizeof(patterns) / sizeof(patterns[0]); ++marker) {
            int forward = 1;
            int reverse = 1;
            for (size_t byte = 0; byte < sizeof(patterns[0]); ++byte) {
                forward &= content[offset + byte] == patterns[marker][byte];
                reverse &= content[offset + byte] == patterns[marker][sizeof(patterns[0]) - 1 - byte];
            }
            if (forward || reverse) {
                ++count;
            }
        }
    }
    state->copies = count;
    return NULL;
}

static enum check_status run_owned_stack(uint64_t (*operation)(void),
                                        size_t *copies, uint64_t *result) {
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || (uintmax_t)page > SIZE_MAX) {
        return CHECK_ALLOCATION;
    }
    const size_t alignment = (size_t)page;
    if (alignment < sizeof(void *) || (alignment & (alignment - 1)) != 0) {
        return CHECK_ALLOCATION;
    }
    void *memory = NULL;
    if (posix_memalign(&memory, alignment, STACK_BYTES) != 0) {
        return CHECK_ALLOCATION;
    }
    // The C caller owns and initializes the backing allocation. The worker
    // scans its own still-live allocation; join before reading its count or
    // reclaiming either allocation. Never inspect freed thread stacks.
    memset(memory, 0, STACK_BYTES);
    pthread_attr_t attributes;
    if (pthread_attr_init(&attributes) != 0) {
        free(memory);
        return CHECK_THREAD;
    }
    if (pthread_attr_setstack(&attributes, memory, STACK_BYTES) != 0) {
        (void)pthread_attr_destroy(&attributes);
        free(memory);
        return CHECK_THREAD;
    }
    struct worker_state *state = malloc(sizeof(*state));
    if (state == NULL) {
        (void)pthread_attr_destroy(&attributes);
        free(memory);
        return CHECK_ALLOCATION;
    }
    *state = (struct worker_state){operation, 0, memory, 0};
    pthread_t thread;
    if (pthread_create(&thread, &attributes, worker, state) != 0) {
        (void)pthread_attr_destroy(&attributes);
        free(state);
        free(memory);
        return CHECK_THREAD;
    }
    // If joining fails, leave both allocations alive until process exit. The
    // worker may still use its stack and argument; neither may be reclaimed.
    if (pthread_join(thread, NULL) != 0) {
        (void)pthread_attr_destroy(&attributes);
        return CHECK_THREAD;
    }
    if (pthread_attr_destroy(&attributes) != 0) {
        free(state);
        free(memory);
        return CHECK_THREAD;
    }
    *copies = state->copies;
    *result = state->result;
    free(state);
    free(memory);
    return CHECK_OK;
}

int main(void) {
    const struct operation operations[] = {
        {stack_check_small, RESULT_NORMAL},
        {stack_check_large, RESULT_NORMAL},
        {stack_check_small_error, RESULT_ERROR},
        {stack_check_large_error, RESULT_ERROR},
#if ENABLE_UNWIND
        {stack_check_small_unwind, RESULT_UNWIND},
        {stack_check_large_unwind, RESULT_UNWIND},
#endif
    };
    size_t controls = 0;
    for (uint32_t field = 0; field < FIELD_COUNT; ++field) {
        if (stack_check_input(field, UINT32_C(0x53677189), UINT32_C(0x172b394d)) != 1) {
            return CHECK_RESULT;
        }
        uint64_t expected = 0;
        size_t copies = 0;
        enum check_status status = run_owned_stack(stack_check_control, &copies, &expected);
        if (status != CHECK_OK) {
            return status;
        }
        if (copies == 0) {
            (void)fprintf(stderr, "STACK_RUNTIME_CONTROL_MISSING field=%" PRIu32 "\n", field);
            return CHECK_CONTROL;
        }
        controls += copies;
        for (size_t operation = 0; operation < sizeof(operations) / sizeof(operations[0]); ++operation) {
            uint64_t result = 0;
            status = run_owned_stack(operations[operation].run, &copies, &result);
            if (status != CHECK_OK) {
                return status;
            }
            if (copies != 0) {
                (void)fprintf(stderr, "STACK_RUNTIME_RETENTION field=%" PRIu32 " operation=%zu copies=%zu\n",
                              field, operation, copies);
                return CHECK_RETENTION;
            }
            const uint64_t wanted = operations[operation].kind == RESULT_NORMAL ? expected :
                operations[operation].kind == RESULT_ERROR ? UINT64_C(42) : UINT64_C(85);
            if (result != wanted) {
                return CHECK_RESULT;
            }
        }
    }
    // The dirty canary must make every field's control independently observable.
    if (controls == 0) {
        return CHECK_CONTROL;
    }
    return printf("STACK_RUNTIME_VALID native fields=%d controls=%zu retained=0\n",
                  FIELD_COUNT, controls) < 0 ? CHECK_IO : CHECK_OK;
}
