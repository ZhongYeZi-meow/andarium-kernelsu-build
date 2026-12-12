/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifdef __APPLE__
/* Darwin A64 treats ';' as a comment, not an assembler statement separator. */
#define SYM_CODE_START(n) .globl _##n %% _##n:
#define SYM_CODE_END(n)
#else
#define SYM_CODE_START(n) .globl n; .type n, %notype; n:
#define SYM_CODE_END(n) .size n, .-n
#endif
#ifdef __APPLE__
#define SYM_FUNC_START(n) .globl _##n %% _##n:
#define SYM_FUNC_END(n)
#else
#define SYM_FUNC_START(n) .globl n; .type n, %function; n:
#define SYM_FUNC_END(n) .size n, .-n
#endif
