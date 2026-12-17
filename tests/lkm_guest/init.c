// SPDX-License-Identifier: GPL-2.0-or-later
/* Freestanding Linux arm64 /init for the fixed UML self-test archive. */
#ifdef KSU_GKI_REJECTION
#define MODULE "kernelsu"
#else
#define MODULE "kernarium_module_probe"
#endif
#define SYS_MODULE "/sys/module/" MODULE
#define PTR(p) ((long)(p))

enum {
    mount_fs = 40, open_at = 56, close_fd = 57, read_fd = 63, write_fd = 64,
    exit_group = 94, delete_module = 106, reboot = 142, uname = 160,
    finit_module = 273
};

static long invoke(long nr, long a, long b, long c)
{
    register long x0 asm("x0") = a;
    register long x1 asm("x1") = b;
    register long x2 asm("x2") = c;
    register long x3 asm("x3") = 0;
    register long x4 asm("x4") = 0;
    register long x8 asm("x8") = nr;
    asm volatile("svc 0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory", "cc");
    return x0;
}

static long open_read(const char *path)
{
    return invoke(open_at, -100, PTR(path), 0);
}

static long output = 1;

static void record(const char *label, const char *value)
{
    char line[160];
    unsigned n = 0;
    const char *parts[] = {"LKMTEST ", label, value, "\n"};
    for (unsigned i = 0; i < 4; i++)
        for (const char *p = parts[i]; *p && n < sizeof(line); p++)
            line[n++] = *p;
    if (invoke(write_fd, output, PTR(line), n) != n && output != 1)
        invoke(write_fd, 1, PTR(line), n);
}

static __attribute__((noreturn)) void finish(void)
{
    invoke(reboot, 0xfee1dead, 672274793, 0x4321fedc);
    invoke(exit_group, 1, 0, 0);
    __builtin_trap();
}

static void check(const char *stage, long rc)
{
    if (rc >= 0)
        return;
    char number[24];
    char *p = number + sizeof(number);
    *--p = 0;
    unsigned long err = 0UL - (unsigned long)rc;
    do {
        *--p = '0' + err % 10;
        err /= 10;
    } while (err);
    *--p = '=';
    record("FAIL ", stage);
    record("errno", p);
    finish();
}

static void require_absent(const char *stage)
{
    long fd = open_read(SYS_MODULE);
    if (fd != -2) /* ENOENT */
        check(stage, fd < 0 ? fd : -17);
}

__attribute__((noreturn)) void _start(void)
{
    static char uts[6][65];
    check("devtmpfs", invoke(mount_fs, PTR("devtmpfs"), PTR("/dev"), PTR("devtmpfs")));
    long kmsg = invoke(open_at, -100, PTR("/dev/kmsg"), 1);
    if (kmsg >= 0)
        output = kmsg;
    check("uname", invoke(uname, PTR(uts), 0, 0));
    record("release=", uts[2]);
    check("sysfs", invoke(mount_fs, PTR("sysfs"), PTR("/sys"), PTR("sysfs")));
    require_absent("pre-existing");
    long fd = open_read("/" MODULE ".ko");
    check("open-probe", fd);
    record("loading", "");
    long rc = invoke(finit_module, fd, PTR(""), 0);
    invoke(close_fd, fd, 0, 0);
#ifdef KSU_GKI_REJECTION
    /* The pinned GKI object has a different struct module size. */
    if (rc != -8) {
        check("unexpected-errno", rc);
        record("FAIL ", "unexpected-load");
        finish();
    }
    record("rejected ", "errno=8");
    require_absent("still-present");
    record("absent", "");
    finish();
#else
    check("finit_module", rc);
    record("loaded", "");

    char value[8];
    fd = open_read(SYS_MODULE "/parameters/result");
    long count = fd;
    if (fd >= 0) {
        count = invoke(read_fd, fd, PTR(value), sizeof(value));
        invoke(close_fd, fd, 0, 0);
    }
    int valid = count == 3 && value[0] == '4' && value[1] == '2' && value[2] == '\n';
    if (valid) {
        value[2] = 0;
        record("result=", value);
    }
    /* Attempt a normal unload even if the parameter check failed. */
    check("delete_module", invoke(delete_module, PTR(MODULE), 0, 0));
    require_absent("still-present");
    record("absent", "");
    check("read-result", count);
    if (!valid) {
        record("FAIL ", "unexpected-result");
        finish();
    }
    record("complete", "");
    finish();
#endif
}
