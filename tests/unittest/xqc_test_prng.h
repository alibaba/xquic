/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_TEST_PRNG_H
#define XQC_TEST_PRNG_H

#include <stdint.h>

/*
 * The generator of the inputs that a unit test draws at random. A test
 * seeds its own with a constant, so that it draws the same inputs on every
 * run, and a failure comes back on the next run. The generator of the C
 * library cannot do that: the library draws from random() too, through
 * xqc_random(), as does every test that ran before, and in glibc rand()
 * shares its state.
 *
 * SplitMix64 (Steele, Lea and Flood, OOPSLA 2014): a full-period sequence
 * from any seed, 0 included.
 */
typedef struct xqc_test_prng_s {
    uint64_t state;
} xqc_test_prng_t;

static inline uint64_t
xqc_test_prng_next(xqc_test_prng_t *prng)
{
    uint64_t z;

    prng->state += 0x9e3779b97f4a7c15ULL;
    z = prng->state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

#endif /* XQC_TEST_PRNG_H */
