// Copyright (c) 2024-2026 Lars-Christian Schulz
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#include "scitra/scitra-tun/cli_args.hpp"
#include "scitra/scitra-tun/scitra_tun.hpp"
#include "scitra/scitra-tun/sys_net.hpp"
#include "scitra/scitra-tun/service.hpp"

#include <spdlog/spdlog.h>
#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <spdlog/sinks/stdout_sinks.h>

#include <bsd/libutil.h>
#include <sys/capability.h>
#include <sys/resource.h>

#include <algorithm>
#include <iostream>
#include <memory>
#include <ranges>
#include <signal.h>
#include <system_error>
#include <vector>


extern const char* VERSION;

static std::unique_ptr<Arguments> parseCommandLine(int argc, char* argv[])
{
    static const std::array modeMap = {
        std::make_pair("normal", Mode::Normal),
        std::make_pair("gateway", Mode::Gateway)
    };

    using LogLevel = std::pair<const char*, spdlog::level::level_enum>;
    static const std::array logLevelMap = {
        LogLevel{"trace", spdlog::level::trace},
        LogLevel{"debug", spdlog::level::debug},
        LogLevel{"info", spdlog::level::info},
        LogLevel{"warning", spdlog::level::warn},
        LogLevel{"error", spdlog::level::err},
        LogLevel{"critical", spdlog::level::critical}
    };

    auto args = std::make_unique<Arguments>();
    CLI::App app{"scitra-tun: Userspace SCION-IP Translator"};

    app.add_option("-a,--address", args->publicAddress,
        "Public IP address of Scitra in the SCION-AS-internal network."
        " May include a prefix length in CIDR notation in gateway mode or if"
        " underlay prefix translation is enabled (-x,--xlat-underlay).")
        ->required();
    app.add_flag("--tui", args->tui, "Start with TUI");
    app.add_option("--policy", args->policy,
        "Path to a JSON file containing path policies");
    app.set_config("--config", "",
        "Configuration file containing command line options in ini or TOML syntax.");
    app.set_version_flag("-v,--version", std::format("Scitra-TUN {}", VERSION));

    auto tra = app.add_option_group("Translation");
    tra->add_option("-m,--mode", args->mode,
        "Operating mode, either normal or gateway. Normal mode is the default.")
        ->transform(CLI::CheckedTransformer(modeMap));
    tra->add_option("-t,--tun-addr", args->tunAddress,
        "Override the address assigned to the TUN device with another IPv6 address."
        " By default, the TUN address is derived from the public IP address.");
    tra->add_option("-e,--tun-extra", args->extraAddresses,
        "Additional addresses assigned to the TUN interface for MPTCP connections as"
        " comma-separated list.")
        ->delimiter(',')->allow_extra_args(false);
    tra->add_option("-n,--tun-name", args->tunDevice,
        "Name of the TUN device created by scitra-tun (default \"scion\")");
    tra->add_flag("-x,--xlat-underlay", args->xlatUnderlay,
        "Enabled underlay prefix translation. Only possible with an IPv6 underlay.");
    tra->add_flag("-s,--scmp", args->enableScmpDispatch,
        "Accept SCMP packets at the endhost/dispatcher port (30041/UDP)");
    tra->add_option("-p,--ports", args->ports,
        "Statically forwarded TCP/UDP ports as comma-separated list."
        " In gateway mode, this list may contain IP:Port pairs. If ports without an IP are given"
        " in gateway mode, the port is forwarded from the public address (-a,--address).")
        ->delimiter(',')->allow_extra_args(false);

    auto sci = app.add_option_group("SCION");
    sci->add_option("-d,--sciond", args->sciond,
        "SCION daemon address (default \"127.0.0.1:30255\")")
        ->envname("SCION_DAEMON_ADDRESS");
    sci->add_option("--sciond-retry", args->sciondRetries,
        "Retry connecting to the SCION daemon up to N times if the initial connection attempt"
        " fails. (default 0)");
    sci->add_option("--sciond-delay", args->sciondDelay,
        "Milliseconds to wait between connection attempts to the SCION daemon. The default of zero"
        " sets a 200ms delay with exponential backoff. (default: 0)");

    auto mtu = app.add_option_group("MTU");
    mtu->add_option("-i,--interface", args->publicInterface,
        "Network interface through which other SCION hosts can be reached."
        " This interface determines the default maximum MTU. If not given, the"
        " interface is determined from the public IP address (-a,--address).");
    mtu->add_option("-M,--mtu", args->tunMtu,
        "Override the default MTU of the TUN interface.");
    mtu->add_option("-u,--underlay-mtu", args->underlayMtu,
        "The minimum link-layer underlay PMTU to any SCION router or host in the"
        " local AS. Setting this value causes Scitra-TUN to ignore the AS-internal"
        " MTU learned from the SCION daemon.");

    auto stun = app.add_option_group("STUN");
    stun->add_flag("-S,--stun", args->stun, "Attempt NAT traversal");
    stun->add_option("--stun-port", args->stunPort,
        "Port at which STUN servers are expected. If set to zero or not specified, STUN is"
        " multiplexed on the same port as SCION.");
    stun->add_option("--stun-timeout", args->stunTimeout,
        "Timeout for NAT bindings. That is, after how many seconds of inactivity a STUN request"
        " must be repeated. (default 30)");

    auto sys = app.add_option_group("System");
    sys->add_flag_function("--daemon", [](std::int64_t count) {
        if (count > 0) service::setRunningAsService();
    }, "Run as a systemd daemon.");
    sys->add_option("--pid", args->pidfile,
        "File to which Scitra-TUN will write its PID. The file will be locked as long as"
        " Scitra-TUN is running. Attempting to start a second instance of Scitra-TUN with"
        " the same PID file will cause the second instance to exit immediately.");
    sys->add_option("-q,--queues", args->queues,
        "Number of TUN queues and threads (default: 1)")
        ->check(CLI::Range(1, 64));
    sys->add_option("-T,--threads", args->threads,
        "Number of socket worker threads (default: 1)")
        ->check(CLI::Range(1, 64));
    sys->add_option("--rcvbuf", args->recvBufferSize,
        "Receive buffer size of the underlay UDP sockets in bytes. Set to zero to use the system"
        " default (net.core.rmem_default). (default: 4194304 (4 MiB))")
        ->check(CLI::Range(0, 32 * 1024 * 1024));
    sys->add_option("--txqueuelen", args->tunTxQueueLen,
        "Transmit queue length of the TUN interface in packets. The TUN interfaces's transmit"
        " queue buffers packets before they are read by Scitra-TUN. Set to 0 to keep the system"
        " default (500). (default 5000)")
        ->check(CLI::Range(0, 1 << 16));
    sys->add_option("--nofiles", args->maxFileDesc,
        "Raises the maximum number of open file descriptors up to the hard limit. As every SCION"
        " underlay socket requires a file descriptor the default maximum (typically 1024) might be"
        " reached quickly, especially in Gateway mode. (minimum: 1024).")
        ->check(CLI::Range(1024, 1 << 30));

    auto log = app.add_option_group("Log");
    log->add_option("-l,--log-level", args->logLevel,
        "Log level (default: warning)")->transform(CLI::CheckedTransformer(logLevelMap));
    log->add_option("--log-file", args->logFile,
        "Path to log file. Log is written to stderr if this option is not given.");

    try {
        app.parse(argc, argv);
        std::ranges::sort(args->ports);
        return args;
    }
    catch (const CLI::ParseError& e) {
        std::exit(app.exit(e));
    }
}

class PidFile
{
private:
    struct PidFileDeleter {
        void operator()(pidfh* pfh) const {
            if (pfh) pidfile_remove(pfh);
        }
    };
    std::unique_ptr<pidfh, PidFileDeleter> pfh;

public:
    PidFile() : pfh(nullptr, PidFileDeleter()) {}

    PidFile(std::filesystem::path path)
        : pfh(nullptr, PidFileDeleter())
    {
        pid_t other = 0;
        pfh.reset(pidfile_open(path.c_str(), 0644, &other));
        if (!pfh) {
            if (errno == EEXIST) {
                throw std::runtime_error(std::format(
                    "Scitra-TUN is already running with PID {}", other));
            }
            throw std::system_error(std::error_code(errno, std::system_category()));
        }
        if (pidfile_write(pfh.get())) {
            throw std::system_error(std::error_code(errno, std::system_category()));
        }
    }
};

static void blockSignals()
{
    sigset_t sigset;
    sigfillset(&sigset);
    sigdelset(&sigset, SIGWINCH);
    if (pthread_sigmask(SIG_BLOCK, &sigset, nullptr))
        throw std::system_error(errno, std::generic_category());
}

static void setFileDescLimit(rlim_t limit)
{
    rlimit cur = {};
    if (getrlimit(RLIMIT_NOFILE, &cur))
        throw std::system_error(errno, std::generic_category(), "Cannot get open file limit");

    if (limit > cur.rlim_max) {
        limit = cur.rlim_max;
        spdlog::warn("Open file limit clamped to {} by hard limit", limit);
    }
    rlimit req = {
        .rlim_cur = limit,
        .rlim_max = std::max(limit, cur.rlim_max),
    };
    if (setrlimit(RLIMIT_NOFILE, &req))
        throw std::system_error(errno, std::generic_category(), "Cannot raise open file limit");
}

// Drop all effective, permitted and inheritable capabilites except for
// - CAP_NET_BIND_SERVICE
// - CAP_NET_RAW if keepNetRaw is true
// - CAP_NET_ADMIN if keepNetRaw is true and CAP_NET_RAW is not available
//
// CAP_NET_BIND_SERVICE allows binding SCION sockets to privileged ports < 1024.
// CAP_NET_RAW or CAP_NET_ADMIN allow binding sockets to nonlocal addresses in
// gateway mode.
static int dropCapabilities(bool keepNetRaw) noexcept
{
    auto caps = cap_get_proc();
    if (caps == NULL) return -1;

    int nCaps = 0;
    cap_value_t setCaps[3] = {};

    cap_flag_value_t cap = CAP_CLEAR;
    if (cap_get_flag(caps, CAP_NET_BIND_SERVICE, CAP_PERMITTED, &cap) == -1) {
        cap_free(caps);
        return -1;
    }
    if (cap == CAP_SET) setCaps[nCaps++] = CAP_NET_BIND_SERVICE;
    if (keepNetRaw) {
        if (cap_get_flag(caps, CAP_NET_RAW, CAP_PERMITTED, &cap) == -1) {
            cap_free(caps);
            return -1;
        }
        if (cap == CAP_SET) {
            setCaps[nCaps++] = CAP_NET_RAW;
        } else {
            // If we don't have CAP_NET_RAW, try keeping CAP_NET_ADMIN
            // which also allows transparent proxying.
            if (cap_get_flag(caps, CAP_NET_ADMIN, CAP_PERMITTED, &cap) == -1) {
                cap_free(caps);
                return -1;
            }
            if (cap == CAP_SET) setCaps[nCaps++] = CAP_NET_ADMIN;
        }
    }

    if (cap_clear(caps) == -1) {
        cap_free(caps);
        return -1;
    }
    if (nCaps > 0) {
        if (cap_set_flag(caps, CAP_PERMITTED, nCaps, setCaps, CAP_SET) == -1) {
            cap_free(caps);
            return -1;
        }
        if (cap_set_flag(caps, CAP_EFFECTIVE, nCaps, setCaps, CAP_SET) == -1) {
            cap_free(caps);
            return -1;
        }
    }

    int res = cap_set_proc(caps);
    cap_free(caps);
    return res;
}

void uiLoop(ScitraTun& app);

int main(int argc, char* argv[])
{
    auto args = parseCommandLine(argc, argv);
    try {
        if (args->logFile.empty()) {
            if (args->tui)
                spdlog::set_default_logger(spdlog::stderr_logger_mt("log"));
            else
                spdlog::set_default_logger(spdlog::stderr_color_mt("log"));
        } else {
            spdlog::set_default_logger(spdlog::basic_logger_mt("log", args->logFile));
        }
        spdlog::set_pattern("[%Y-%m-%d %T.%e] [%t] [%^%l%$] %v");
        spdlog::set_level(args->logLevel);
        spdlog::flush_on(spdlog::level::debug);
    }
    catch (const spdlog::spdlog_ex& e) {
        std::cerr << "Log init failed: " << e.what() << std::endl;
    }

    PidFile pid;
    if (!args->pidfile.empty()) {
        try {
            pid = PidFile(args->pidfile);
        }
        catch (const std::exception& e) {
            spdlog::critical(std::format("Error creating/opening PID file: {}", e.what()));
            return EXIT_FAILURE;
        }
    }

    try {
        blockSignals();
        if (args->maxFileDesc) setFileDescLimit(args->maxFileDesc);
        Socket::configureRecvBuffer(args->recvBufferSize);
        Socket::configureStun(args->stun, args->stunPort, args->stunTimeout);

        ScitraTun app(*args);
        bool tui = args->tui;
        if (dropCapabilities(args->mode == Mode::Gateway))
            spdlog::error("Dropping capabilities failed");
        args.reset();

        app.run();
        service::setServiceStatus(service::Status::Running);
        if (tui) uiLoop(app);
        app.join();
        service::setServiceStatus(service::Status::Stopped);
    }
    catch (const std::exception& e) {
        spdlog::critical(e.what());
        std::cerr << e.what() << std::endl;
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
