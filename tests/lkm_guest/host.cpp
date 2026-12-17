// SPDX-License-Identifier: GPL-2.0-or-later
// One process, one temporary guest, no application data.
#include <boot_initramfs.hpp>
#include <uml/emulator.h>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <pthread.h>
#include <string>
#include <vector>

int main(int argc, char **argv)
{
#ifdef KSU_GKI_REJECTION
    if (argc != 4)
#else
    if (argc != 3)
#endif
        return 2;
    const std::filesystem::path build{argv[1]};
    uml::boot::InitramfsArchive archive;
    archive.addDirectory("/dev", 0755, 0);
    archive.addDirectory("/sys", 0755, 0);
    archive.addHostFile("/init", argv[2], 0755);
#ifdef KSU_GKI_REJECTION
    archive.addHostFile("/kernelsu.ko", argv[3], 0400);
#else
    archive.addHostFile("/kernarium_module_probe.ko", build / "kernarium_module_probe.ko", 0400);
#endif
    uml::boot::writeNewFile("initrd", archive.serialize());
    uml::boot::writeNewFile("empty.img", std::vector<std::byte>(1024 * 1024));

    const auto image = build / "experimental-vmlinux";
    std::vector<char> bytes(std::filesystem::file_size(image));
    if (!std::ifstream(image, std::ios::binary).read(bytes.data(), bytes.size()))
        return 3;
    sigset_t timer;
    sigemptyset(&timer);
    sigaddset(&timer, SIGALRM);
    if (pthread_sigmask(SIG_BLOCK, &timer, nullptr) != 0)
        return 4;
    std::signal(SIGPIPE, SIG_IGN);
    uml_emulator_config config{};
    config.abi_version = UML_EMULATOR_ABI_VERSION;
    config.struct_size = sizeof(config);
    config.kernel_image = bytes.data();
    config.kernel_image_size = bytes.size();
    uml_emulator *guest = nullptr;
    int status = uml_emulator_create(&config, &guest);
    if (status != UML_EMULATOR_OK) {
        std::fprintf(stderr, "LKMHOST create=%d\n", status);
        return 5;
    }
    const auto disk = "ubd0c=" + std::filesystem::absolute("empty.img").string();
    const auto initrd = "initrd=" + std::filesystem::absolute("initrd").string();
    const char *args[] = {"uml-lkm-test", disk.c_str(), initrd.c_str(),
        "mem=512M", "ncpus=1", "console=ttyS0", "loglevel=8", "panic=1",
        "rdinit=/init", "init=/missing-test-init"};
    const int rc = uml_emulator_run(guest, static_cast<int>(std::size(args)), args, nullptr);
    uml_emulator_run_end end{};
    end.struct_size = sizeof(end);
    status = uml_emulator_get_run_end(guest, &end);
    uml_emulator_destroy(guest);
    std::fprintf(stderr, "LKMHOST rc=%d status=%d end=%d\n", rc, status, int(end.kind));
    return rc == 0 && status == UML_EMULATOR_OK && end.kind == UML_EMULATOR_RUN_END_POWER_OFF ? 0 : 6;
}
