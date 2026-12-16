/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TEST_LINUX_PRINTK_H
#define TEST_LINUX_PRINTK_H
#include <test-kernel.h>

void test_log_emit(const char *level, const char *format, ...);
#define pr_info(...) test_log_emit("info", __VA_ARGS__)
#define pr_warn_ratelimited(...) test_log_emit("warn", __VA_ARGS__)
#define pr_err_ratelimited(...) test_log_emit("err", __VA_ARGS__)

#endif
