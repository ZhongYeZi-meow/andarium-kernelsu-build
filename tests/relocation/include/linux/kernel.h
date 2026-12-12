/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RELOCATION_TEST_KERNEL_H
#define RELOCATION_TEST_KERNEL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef uint16_t u16;
typedef uint32_t u32;
typedef unsigned long long u64;
typedef long long s64;
#ifdef __cplusplus
extern "C" {
#endif
void relocation_test_error(const char *format, ...);
#ifdef __cplusplus
}
#endif
#define pr_err(...) relocation_test_error(__VA_ARGS__)
#endif
