// SPDX-License-Identifier: GPL-2.0-or-later
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "uapi/ksu.h"

int main()
{
    int fd = -1;
    syscall(SYS_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &fd);
    if (fd < 0) {
        std::fprintf(stderr, "KernelSU driver fd not installed: errno=%d (%s)\n", errno, std::strerror(errno));
        return 1;
    }
    ksu_get_info_cmd info{};
    if (ioctl(fd, KSU_IOCTL_GET_INFO, &info) != 0 || !info.version || info.uapi_version != KERNEL_SU_UAPI_VERSION) {
        std::fprintf(stderr, "GET_INFO failed: version=%u uapi=%u errno=%d\n", info.version, info.uapi_version, errno);
        return 2;
    }
    const auto uid = getuid();
    errno = 0;
    const int grant = ioctl(fd, KSU_IOCTL_GRANT_ROOT, nullptr);
    const int grant_errno = errno;
    ksu_set_app_profile_cmd profile{};
    profile.profile.version = KSU_APP_PROFILE_VER;
    profile.profile.curr_uid = uid;
    std::strcpy(profile.profile.key, "org.example.kernelsu.ciprobe.denied");
    errno = 0;
    const int write = ioctl(fd, KSU_IOCTL_SET_APP_PROFILE, &profile);
    const int write_errno = errno;
    close(fd);
    const bool passed = uid == 2000 && getuid() == uid && !(info.flags & KSU_GET_INFO_FLAG_LKM)
        && !(info.flags & KSU_GET_INFO_FLAG_MANAGER) && grant == -1 && grant_errno == EPERM
        && write == -1 && write_errno == EPERM;
    std::printf("{\"status\":\"%s\",\"uid\":%u,\"version\":%u,\"uapi\":%u,\"flags\":%u,"
                "\"grant_errno\":%d,\"profile_write_errno\":%d}\n",
                passed ? "passed" : "failed", uid, info.version, info.uapi_version, info.flags,
                grant_errno, write_errno);
    return passed ? 0 : 3;
}
