/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <test-kernel.h>
/* The real Kbuild host headers expose this compiler-attributes macro. */
#define noinline __attribute__((__noinline__))
