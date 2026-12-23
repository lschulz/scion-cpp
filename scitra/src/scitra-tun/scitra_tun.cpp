// Copyright (c) 2024-2025 Lars-Christian Schulz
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

#include "scitra/crypto.hpp"
#include "scitra/scitra-tun/debug.hpp"
#include "scitra/scitra-tun/scitra_tun.hpp"
#include "scitra/scitra-tun/service.hpp"
#include "scitra/scitra-tun/sys_net.hpp"

#include <spdlog/spdlog.h>

#include <charconv>
#include <ranges>
#include <signal.h>

using namespace std::chrono_literals;
using scion::generic::IPAddress;
using scion::generic::IPEndpoint;

// Maximum packet size including headers and headroom.
static constexpr std::size_t PACKET_BUFFER_SIZE = 9000;
// Minimum safe MTU for SCION with an IPv4 underlay.
static constexpr std::uint16_t SAFE_MTU_IPV4 = 576 - 28;
// Minimum safe MTU for SCION with an IPv6 underlay.
static constexpr std::uint16_t SAFE_MTU_IPV6 = 1280 - 48;
// Size of the UDP/IPv4 underlay in bytes.
static constexpr int IPv4_UNDERLAY_SIZE = 28;
// Size of the UDP/IPv6 underlay in bytes.
static constexpr int IPv6_UNDERLAY_SIZE = 48;

// Minimum time a path must be valid in order to be used by active and passive
// flows. Active flows should switch path sooner than passive ones so that when
// scitra is communicating with another instance of itself the active side can
// switch paths first.
static const auto ACTIVE_FLOW_MIN_PATH_LIFE = 60s;
static const auto PASSIVE_FLOW_MIN_PATH_LIFE = 10s;

static PathCacheOptions PATH_CACHE_OPTS = {
    .minAcceptedLifetime = 5min,
    .refreshAtRemaining = 10min,
    .refreshInterval = 30min,
};

// Returns the minimum overhead SCION adds over IPv6 with either a UDP/IPv4 or
// UDP/IPv6 underlay.
static int minScionOverhead(bool underlayIsIPv6)
{
    constexpr int IPv6_HEADER = 40; // IPv6 header
    constexpr int SCION_IPv4 = 36;  // SCION header with IPv4 host addresses
    constexpr int SCION_IPv6 = 60;  // SCION header with IPv6 host addresses
    if (!underlayIsIPv6)
        return IPv4_UNDERLAY_SIZE + SCION_IPv4 - IPv6_HEADER;
    else
        return IPv6_UNDERLAY_SIZE + SCION_IPv6 - IPv6_HEADER;
};

// Calls function `f`. If `retry(f())` is true, retries calling the function up
// to `retries` times with `delay` milliseconds between attempts. The delay is
// increased by the `backoff` factor after every failed retry.
template <typename F, typename G>
static auto retry(
    unsigned int retries, std::chrono::milliseconds delay, unsigned int backoff,
    F f, G retry)
{
    auto res = f();
    auto wait = delay;
    for (unsigned int i = 0; i < retries; ++i) {
        if (!retry(res)) return res;
        std::this_thread::sleep_for(wait);
        res = f();
        wait *= backoff;
    }
    return res;
}

///////////////
// ScitraTun //
///////////////

ScitraTun::ScitraTun(const Arguments& args)
    : ioCtx(1)
    , signals(ioCtx)
    , eventTimer(ioCtx)
    , grpcIoCtx()
    , grpcWorkGuard(grpcIoCtx.get_executor())
    , daemon(grpcIoCtx, args.sciond)
    , mode(args.mode)
    , xlatUnderlay(args.xlatUnderlay)
    , enableScmpDispatch(args.enableScmpDispatch)
    , netDevice(args.publicInterface)
    , tunDevice(args.tunDevice)
    , configQueues(args.queues)
    , configThreads(args.threads)
    , policyFile(args.policy)
    , pathCache(std::make_unique<SharedPathCache>(PATH_CACHE_OPTS))
{
    // Signals handled by signalHandler()
    signals.add(SIGINT);
    signals.add(SIGTERM);
    signals.add(SIGHUP);
    signals.add(SIGUSR1);
    signals.add(SIGUSR2);

    // Get local AS info from daemon
    {
        auto delay = 200ms;
        unsigned int backoff = 2;
        if (args.sciondDelay > 0) {
            delay = std::chrono::milliseconds(args.sciondDelay);
            backoff = 1;
        }
        auto maybe = retry(args.sciondRetries, delay, backoff, [this]() {
            return daemon.rpcAsInfo(IsdAsn());
        }, [&](const auto& maybe) {
            if (isError(maybe)) {
                spdlog::warn("Retry connecting to SCION daemon at '{}': {}",
                    args.sciond, fmtError(maybe.error()));
                return true;
            }
            return false;
        });
        if (isError(maybe)) {
            throw std::runtime_error(std::format(
                "Error connecting to SCION daemon at '{}': {}",
                args.sciond, fmtError(maybe.error())));
        }
        localAS = *maybe;
    }

    // Parse public interface address
    auto ec = parseInterface(args.publicAddress, publicIP, publicPrefixLen);
    if (ec) throw std::runtime_error("Public IP address is invalid");
    if (xlatUnderlay) {
        if (!publicIP.is6()) {
            throw std::runtime_error("Underlay prefix translation requires an IPv6 underlay");
        } else if (publicIP.isScion()) {
            throw std::runtime_error(std::format(
                "The public IP address {} is already SCION-mapped, underlay translation is not"
                " necessary.", publicIP));
        } else if (publicPrefixLen == 128) {
            throw std::runtime_error("Underlay prefix translation requires a prefix length < 128.");
        }
    } else if (!publicIP.is4() && !publicIP.isScion()) {
        throw std::runtime_error(
            " The public IP address must either be an IPv4 or SCION-mapped IPv6 address.");
    }

    // Generate SCION-mapped IPv6
    if (xlatUnderlay) {
        auto scionPrefix = mapIsdAsn(localAS.isdAsn);
        if (isError(scionPrefix)) throw std::runtime_error(std::format(
            "Local AS {} cannot be mapped to IPv6", localAS.isdAsn));
        mappedIP = translatePrefix(publicIP, *scionPrefix, publicPrefixLen);
        mappedPrefixLen = publicPrefixLen;
    } else {
        if (auto maybe = mapToIPv6(ScIPAddress(localAS.isdAsn, publicIP)); maybe.has_value()) {
            mappedIP = std::move(*maybe);
            mappedPrefixLen = publicIP.is6() ? publicPrefixLen : (96 + publicPrefixLen);
        } else {
            throw std::runtime_error(std::format("Local SCION address {} cannot be mapped to IPv6",
                ScIPAddress(localAS.isdAsn, publicIP)));
        }
    }

    // Validate prefix length
    if ((publicIP.is6() && publicPrefixLen < 128) || (publicIP.is4() && publicPrefixLen < 32)) {
        if (mode != Mode::Gateway && !xlatUnderlay) throw std::runtime_error(
            "Prefix length in public IP is only valid in gateway mode or if underlay translation"
            " is active. Either specify the address without a prefix length or select a valid"
            " mode.");
    }
    if (publicIP.is6() && publicPrefixLen < 128) {
        const auto minPrefixLen = scionMappedPrefixLen(classifyScionMappedIP(mappedIP));
        if (publicPrefixLen < minPrefixLen) {
            throw std::runtime_error(std::format("Invalid prefix length in {}/{}, must be >= {}",
                publicIP, publicPrefixLen, minPrefixLen));
        }
    }

    // Set SCION source host address for outgoing SCION packets.
    // If underlay prefix translation is active, public IP is not understood as
    // a valid SCION-mapped destination in remote ASes, so mapped IP must be
    // used directly.
    if (xlatUnderlay) {
        scionSrcIP = mappedIP;
        srcPrefixLen = mappedPrefixLen;
    } else {
        scionSrcIP = publicIP;
        srcPrefixLen = publicPrefixLen;
    }

    // Determine TUN address
    if (!args.tunAddress.empty()) {
        if (auto maybe = IPAddress::Parse(args.tunAddress); maybe && maybe->is6()) {
            tunIP = std::move(*maybe);
        } else {
            throw std::runtime_error("Tunnel IP address is invalid");
        }
    } else {
        tunIP = mappedIP;
    }

    // Parse extra addresses
    if (mode != Mode::Normal && !args.extraAddresses.empty()) {
        throw std::runtime_error("MPTCP extra IPs are not compatible with gateway or NAT mode");
    }
    extraIPs.reserve(args.extraAddresses.size());
    for (auto& raw : args.extraAddresses) {
        if (auto maybe = IPAddress::Parse(raw); maybe.has_value()) {
            extraIPs.push_back(std::move(*maybe));
        } else {
            throw std::runtime_error(std::format("Address {} is invalid", raw));
        }
    }

    // Parse forwarded ports
    for (auto& fwd : args.ports) {
        std::uint16_t port;
        const auto end = fwd.data() + fwd.size();
        auto res = std::from_chars(fwd.data(), end, port);
        if (res.ec == std::errc() && res.ptr == end) {
            forwardedPorts.push_back(generic::IPEndpoint(publicIP, port));
        } else if (auto maybe = IPEndpoint::Parse(fwd); maybe.has_value()) {
            if (mode != Mode::Gateway && maybe->host() != publicIP) {
                throw std::runtime_error(
                    "Forwarding a nonlocal endpoint is only possible in gateway mode");
            }
            if (!sameNetwork(maybe->host(), publicIP, publicPrefixLen)) {
                throw std::runtime_error(std::format(
                    "Endpoint {} requested for forwarding in not part of the translated network",
                    *maybe));
            }
            forwardedPorts.push_back(*maybe);
        } else {
            throw std::runtime_error(std::format(
                "{} is not a valid target for port forwarding", fwd));
        }
    }

    // Load path policy
    if (!args.policy.empty()) {
        if (auto ec = loadPathPolicy(policyFile); ec) {
            throw std::runtime_error(std::format("Loading policy from '{}' failed: {}",
                policyFile.string(), fmtError(ec)));
        }
    }

    // Create TUN device
    if (auto tun = createTunQueue(tunDevice); tun.has_value()) {
        tunQueues.emplace_back(std::move(*tun));
    } else {
        throw std::runtime_error(std::format("Can't create TUN interface with name '{}': {}",
            args.tunDevice, tun.error().message()));
    }
    for (int i = 1; i < args.queues; ++i) {
        if (auto tun = createTunQueue(tunDevice); tun.has_value()) {
            tunQueues.emplace_back(std::move(*tun));
        } else {
            throw std::runtime_error(
                std::format("Can't add queue {} to TUN device '{}': {}",
                    i, args.tunDevice, tun.error().message()));
        }
    }

    // Open netlink socket to configure link settings and routing table
    NetlinkRoute netlink;
    if (auto ec = netlink.open(); ec) {
        throw std::runtime_error(
            std::format("Can't open netlink socket: {}", ec.message()));
    }

    // Find public interface device name
    if (netDevice.empty()) {
        if (auto maybe = netlink.findInterfaceByAddr(publicIP); maybe.has_value()) {
            netDevice = std::move(*maybe);
            spdlog::info("Found public SCION interface: {}", netDevice);
        } else {
            throw std::runtime_error(std::format("No interface with IP {} found", publicIP));
        }
    }

    // Configure TUN interface MTU
    const auto underlaySize = publicIP.is6() ? IPv6_UNDERLAY_SIZE : IPv4_UNDERLAY_SIZE;
    if (args.underlayMtu) {
        const auto scionMtu = std::max(0, args.underlayMtu - underlaySize);
        spdlog::info("Replacing SCION MTU {} from daemon with {}", localAS.mtu, scionMtu);
        localAS.mtu = scionMtu;
    }
    auto publicMtu = netlink.getInterfaceMTU(netDevice);
    if (isError(publicMtu)) {
        throw std::runtime_error(
            std::format("Can't get MTU of '{}': {}", netDevice, fmtError(publicMtu.error())));
    }
    int tunMtu = args.tunMtu;
    if (tunMtu <= 0) {
        // By default, the MTU of the TUN interface is set to the maximum IPv6 packet size usable
        // for intra-AS communication with an empty SCION path, so that the effective Path MTU with
        // non-empty paths is always smaller than the interface MTU.
        tunMtu = std::min((int)localAS.mtu + underlaySize, (int)*publicMtu);
        tunMtu -= minScionOverhead(publicIP.is6());
    }
    tunMtu = std::max(tunMtu, 1280); // can't set the MTU lower then the minimum for IPv6
    spdlog::info("TUN MTU = {} ({} SCION MTU, {} public interface)",
        tunMtu, localAS.mtu, *publicMtu);
    if (auto ec = netlink.setInterfaceMTU(tunDevice, (std::uint32_t)tunMtu); ec) {
        throw std::runtime_error(
            std::format("Can't set MTU of '{}': {}", tunDevice, fmtError(ec)));
    }
    localAS.mtu = std::min(localAS.mtu, (std::uint32_t)(tunMtu + underlaySize));

    // Configure TUN interface queue length
    if (args.tunTxQueueLen > 0) {
        if (auto ec = netlink.setInterfaceTxQueueLen(tunDevice, args.tunTxQueueLen); ec) {
            throw std::runtime_error(std::format("Can't set transmit queue length of '{}': {}",
                tunDevice, fmtError(ec)));
        }
    }

    // Configure TUN IP and Route
    if (auto ec = netlink.setInterfaceState(tunDevice, true); ec) {
        throw std::runtime_error(
            std::format("Can't bring TUN interface up: {}", ec.message()));
    }
    if (auto ec = netlink.addAddress(tunIP, 128, tunDevice); ec) {
        throw std::runtime_error(
            std::format("Adding {} to TUN interface failed: {}", tunIP, ec.message()));
    } else {
        spdlog::info("Added primary IP {} to TUN interface", tunIP);
    }
    for (auto& ip : extraIPs) {
        if (auto ec = netlink.addAddress(ip, 128, tunDevice); ec) {
            throw std::runtime_error(
                std::format("Adding {} to TUN interface failed: {}", ip, ec.message()));
        } else {
            spdlog::info("Added {} to TUN interface", ip);
        }
    }

    // Add route to fc00::/8 with TUN IP as the preferred source, so sockets bound to 0::/0 will
    // use the correct source IP even when extra IPs are present.
    // On slow systems, it can take a while for tunIP to become available after assignment.
    auto prefix = generic::IPAddress::MakeIPv6(0xfcull << 56, 0);
    constexpr NetlinkRoute::PrefixLen plen = 8;
    ec = retry(2, 100ms, 1, [&]() {
        return netlink.addRoute(NetlinkRoute::TABLE_MAIN, prefix, plen, tunDevice, &tunIP);
    }, [](const auto& ec) {
        if (ec == std::errc::invalid_argument || ec == std::errc::address_not_available) {
            spdlog::debug("Retrying netlink.addRoute");
            return true;
        }
        return false;
    });
    if (ec) throw std::runtime_error(
        std::format("Adding SCION-mapped IPv6 prefix route failed: {}", ec.message()));
    spdlog::info("Added route to {}/{} via {} src {}", prefix, plen, tunDevice, tunIP);

    // Link SCMP handlers
    pmtu = std::make_unique<PathMtuDiscoverer<>>(localAS.mtu);
    pathCache->setNextScmpHandler(pmtu.get());
}

void ScitraTun::run()
{
    shouldExit = false;
    threads.reserve(configThreads + configQueues + 2);

    // Start signal handler
    asio::co_spawn(ioCtx, signalHandler(), asio::detached);

    // Start timer
    asio::co_spawn(ioCtx, tick(), asio::detached);

    // Start service thread for timers and signal handler
    threads.emplace_back([this] {
        ioCtx.run();
    });
    pthread_setname_np(threads.back().native_handle(), "service");

    // Run gRPC context on its own thread
    threads.emplace_back([this] {
        grpcIoCtx.run();
    });
    pthread_setname_np(threads.back().native_handle(), "grpcIoCtx");

    // Start socket worker threads (IP->SCION)
    workers.reserve(configThreads);
    for (std::uint32_t i = 0; i < configThreads; ++i) {
        auto& worker = *workers.emplace_back(std::make_unique<SocketWorker>(PACKET_BUFFER_SIZE));
        threads.emplace_back([&worker] {
            sigset_t sigset;
            sigfillset(&sigset);
            if (pthread_sigmask(SIG_UNBLOCK, &sigset, nullptr))
                throw std::system_error(errno, std::generic_category());
            worker.ioCtx.run();
        });
        pthread_setname_np(threads.back().native_handle(), std::format("worker{}", i).c_str());
    }

    // Start a thread for every queue of the TUN device (SCION->IP)
    for (auto [i, queue] : std::ranges::enumerate_view(tunQueues)) {
        threads.emplace_back([this] (TunQueue& queue) {
            translateIPtoScion(queue);
        }, std::ref(queue));
        pthread_setname_np(threads.back().native_handle(), std::format("tunQ{}", i).c_str());
    }

    // Open dispatcher socket and start a corresponding coroutine
    if (enableScmpDispatch) {
        generic::IPEndpoint local(publicIP, scion::scitra::DISPATCHER_PORT);
        if (auto res = openSocket(local, true); scion::isError(res)) {
            throw std::runtime_error(std::format("Error opening socket at port {}: {}\n",
                scion::scitra::DISPATCHER_PORT, scion::fmtError(res.error())));
        }
    }

    // Open persistent sockets and start corresponding coroutines
    for (auto& fwd : forwardedPorts) {
        if (fwd.port() != scion::scitra::DISPATCHER_PORT) {
            if (auto res = openSocket(fwd, true); scion::isError(res)) {
                throw std::runtime_error(std::format("Error opening socket at {}: {}\n",
                    fwd, scion::fmtError(res.error())));
            }
        }
    }
}

ScitraTun::~ScitraTun()
{
    stop();
    join();
}

void ScitraTun::stop()
{
    service::setServiceStatus(service::Status::StopPending);

    shouldExit = true;
    grpcWorkGuard.reset();
    grpcIoCtx.stop();

    std::unique_lock lock(socketMutex);
    for (auto& s: sockets)
        s.second->close();
    for (auto& w : workers) {
        w->workGuard.reset();
        w->ioCtx.stop();
    }

    for (auto& queue : tunQueues)
        queue.cancel();

    eventTimer.cancel();
    signals.cancel();
}

void ScitraTun::join()
{
    for (auto& thread : threads)
        thread.join();
    threads.clear();
}

std::vector<PathPtr> ScitraTun::getPaths(const FlowID& flowid, std::uint8_t tc) const
{
    auto paths = pathCache->lookupCached(flowid.src.isdAsn(), flowid.dst.isdAsn());
    if (auto policy = pathPolicy.load()) {
        auto filtered = policy->apply(flowid.src, flowid.dst, flowid.proto, tc, paths);
        paths.resize(filtered.size());
    }
    return paths;
}

void ScitraTun::overrideFlowPath(const FlowID& flowid, PathPtr path)
{
    std::lock_guard lock(flowMutex);
    if (auto i = flows.find(flowid); i != flows.end()) {
        if (i->second->getType() == FlowType::Active && !i->second->isMultipath())
            i->second->lock().setPath(path);
    }
}

void ScitraTun::removeFlow(const FlowID& flowid)
{
    std::lock_guard lock(flowMutex);
    spdlog::debug("Remove flow {}", flowid);
    flows.erase(flowid);
}

void ScitraTun::refreshPaths(IsdAsn dst)
{
    pathCache->prefetch(localAS.isdAsn, dst,
    [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
        return beginPathQuery(cache, src, dst);
    }, true);
}

std::vector<FlowInfo> ScitraTun::exportFlows(bool resetCounters) const
{
    std::vector<FlowInfo> out;
    out.reserve(flows.size());

    std::scoped_lock lock{socketMutex, flowMutex};
    FlowInfo::FlagSet flags;
    FlowState state;
    std::uint8_t tc;
    std::uint32_t token = 0;
    FlowCounters counters;
    std::chrono::steady_clock::time_point lastUsed;
    PathPtr path;

    for (auto& [id, flow] : flows) {
        flags = {};
        if (flow->isMultipath()) flags |= FlowInfo::Flags::Multipath;
        auto fl = flow->lock();
        fl.getState(state);
        if (state > FlowState::CLOSED_WAIT) {
            fl.getTrafficClass(tc).getMptcpToken(token).getLastUpdate(lastUsed)
                .getCounters(counters).getPath(path);
            if (resetCounters) fl.resetCounters();
            out.emplace_back(id, flags, flow->getType(), state, tc,
                flow->getTunAddr(), flow->getPublicAddr(publicIP, publicPrefixLen),
                flow->getLocalPort(), token,
                counters, lastUsed, path, path ? pmtu->getMtu(id.dst.host(), *path) : 0);
        }

        if (flags[FlowInfo::Flags::Multipath]) {
            fl.applyToSubflows([&] (auto& sf) {
                auto sfl = sf.lock();
                sfl.getState(state).getTrafficClass(tc).getMptcpToken(token).getLastUpdate(lastUsed)
                   .getCounters(counters).getPath(path);
                if (resetCounters) sfl.resetCounters();
                out.emplace_back(id, flags, flow->getType(), state, tc,
                sf.getTunAddr(), sf.getPublicAddr(publicIP, publicPrefixLen),
                sf.getLocalPort(), token,
                counters, lastUsed, path, path ? pmtu->getMtu(id.dst.host(), *path) : 0);
            });
        }
    }
    return out;
}

std::error_code ScitraTun::loadPathPolicy(const std::filesystem::path& path)
{
    if (path.empty()) return ErrorCode::FileNotFound;
    auto policy = std::make_shared<path_policy::PolicySet>();
    auto [ec, msg] = policy->loadJsonFile(path);
    if (ec) {
        spdlog::error("Error loading policy from '{}': {}", path.string(), msg);
        return ec;
    }
    pathPolicy.store(policy);
    policyFile = path;
    return ErrorCode::Ok;
}

std::error_code ScitraTun::reloadPathPolicy()
{
    auto ec = loadPathPolicy(policyFile);
    if (!ec) spdlog::info("Path policy reloaded");
    return ec;
}

// Decides what worker thread is assign to the next socket.
// Must only be called while socketMutex is locked.
SocketWorker& ScitraTun::scheduleSocket()
{
    assert(!workers.empty());
    SocketWorker* selected = nullptr;
    std::uint32_t minLoad = -1;
    for (auto& w : workers) {
        auto load = w->sockets;
        if (load < minLoad) {
            selected = w.get();
            minLoad = load;
        }
    }
    return *selected;
}

Maybe<std::shared_ptr<Socket>> ScitraTun::openSocket(const IPEndpoint& localEp, bool persistent)
{
    std::unique_lock lock(socketMutex);
    spdlog::debug("Open socket {} (persistent: {})", localEp, persistent);
    if (shouldExit) return Error(ScitraError::Exiting);
    if (auto i = sockets.find(localEp); i != sockets.end()) {
        return i->second;
    }
    auto& worker = scheduleSocket();
    auto socket = std::make_shared<Socket>(worker, localEp, persistent);
    if (auto ec = socket->open(mode == Mode::Gateway); ec) {
        return Error(ec);
    }
    auto [_, ok] = sockets.insert(std::make_pair(localEp, socket));
    if (!ok) return Error(ScitraError::LogicError);
    asio::co_spawn(worker.ioCtx, translateScionToIP(worker, socket), asio::detached);
    return socket;
}

std::shared_ptr<Flow> ScitraTun::getFlowEgress(
    const PacketBuffer& pkt, FlowID& id, const generic::IPEndpoint& localEp)
{
    std::shared_ptr<Flow> flow;
    std::lock_guard lock(flowMutex);

    // Map MPTCP subflows to SCION flow
    bool subflowSyn = false;
    uint32_t receiverToken = 0;
    if (!extraIPs.empty() && pkt.l4Valid == PacketBuffer::L4Type::TCP) {
        if (pkt.tcp.optMask.MpJoin && pkt.tcp.options.mpJoin.content.index() == 0) {
            // New subflow SYN, demultiplex by receiver token
            subflowSyn = true;
            receiverToken = std::get<0>(pkt.tcp.options.mpJoin.content).receiverToken;
            if (auto i = mpTokenMap.find(receiverToken); i != mpTokenMap.end()) {
                flow = i->second;
                auto sport = flow->getLocalPort(); // remap port to existing flow
                mpPortRemap[localEp] = sport;
                id.src = ScIPEndpoint(id.src.address(), sport);
            }
        } else if (localEp.host() != tunIP) {
            // Packet comes from one of the extra IPs, might need source port remapping
            if (auto i = mpPortRemap.find(localEp); i != mpPortRemap.end()) {
                id.src = ScIPEndpoint(id.src.address(), i->second);
            }
        }
    }

    if (!flow) {
        flow = flows[id];
        if (!flow) {
            bool oneshot = (id.proto == hdr::ScionProto::UDP && id.dst.port() == 53);
            spdlog::debug("New {} flow {}{}",
                toString(FlowType::Active), id, oneshot ? " oneshot" : "");
            flow = Flow::Create(localEp, FlowType::Active, id.proto, oneshot);
            insertFlow(id, flow);
        }
    }

    // Learn the receiver token for additional subflows
    if (subflowSyn) {
        spdlog::debug("MPTCP connection {} has receiver token {:08x}", id, receiverToken);
        mpTokenMap[receiverToken] = flow;
        flow->lock().setMptcpToken(receiverToken);
    } else if (pkt.l4Valid == PacketBuffer::L4Type::TCP && pkt.tcp.optMask.MpCapable) {
        auto& cap = pkt.tcp.options.mpCap;
        if (cap.fieldMask.receiverKey) {
            receiverToken = scion::scitra::sha256_trunc(cap.receiverKey);
            spdlog::debug("MPTCP connection {} has receiver token {:08x} (key {})",
                id, receiverToken, cap.receiverKey);
            mpTokenMap[receiverToken] = flow;
            flow->lock().setMptcpToken(receiverToken);
        }
    }

    return flow;
}

// Get an existing flow or create a new one. If a new flow is created
// it will be of type `type` with local IP endpoint `localIP`.
std::shared_ptr<Flow> ScitraTun::getFlowIngress(
    const FlowID& id, const generic::IPEndpoint& localEp)
{
    std::lock_guard lock(flowMutex);
    auto flow = flows[id];
    if (!flow) {
        bool oneshot = (id.proto == hdr::ScionProto::UDP && localEp.port() == 53);
            spdlog::debug("New {} flow {}{}",
                toString(FlowType::Passive), id, oneshot ? " oneshot" : "");
        flow = Flow::Create(localEp, FlowType::Passive, id.proto, oneshot);
        insertFlow(id, flow);
    }
    return flow;
}

// Insert a new flow into `flows`. flowMutex must be locked while calling this.
void ScitraTun::insertFlow(const FlowID& id, const std::shared_ptr<Flow>& flow)
{
    flows[id] = flow;
    if (trackNewFlows) {
        if (id.proto == hdr::ScionProto::SCMP)
            newLocalEPs.push_back(
                IPEndpoint(flow->getPublicAddr(publicIP, publicPrefixLen), DISPATCHER_PORT));
        else
            newLocalEPs.push_back(flow->getPublicEp(publicIP, publicPrefixLen));
    }
}

// Find an existing flow. Returns nullptr, if the flow is not found.
std::shared_ptr<Flow> ScitraTun::findFlow(const FlowID& id)
{
    std::lock_guard lock(flowMutex);
    auto flow = flows.find(id);
    if (flow == flows.end()) return nullptr;
    return flow->second;
}

std::shared_ptr<Socket> ScitraTun::getSocket(const IPEndpoint& localEp)
{
    std::shared_lock lock(socketMutex);
    if (localEp.port() == DISPATCHER_PORT && !enableScmpDispatch) {
        return nullptr;
    }
    if (auto i = sockets.find(localEp); i != sockets.end()) {
        return i->second;
    } else {
        // Attempt to open a temporary socket
        lock.unlock();
        if (auto s = openSocket(localEp, false); s.has_value()) {
            return *s;
        } else {
            spdlog::error("Cannot open socket at {}: {}", localEp, fmtError(s.error()));
            return nullptr;
        }
    }
}

asio::awaitable<void> ScitraTun::signalHandler()
{
    constexpr auto token = boost::asio::as_tuple(boost::asio::use_awaitable);
    while (!shouldExit) {
        auto [ec, signal] = co_await signals.async_wait(token);
        if (ec) {
            if (ec == std::errc::operation_canceled) {
                co_return;
            } else {
                spdlog::critical("Signal handler error: {}\n", fmtError(ec));
                std::exit(EXIT_FAILURE);
            }
        }
        if (signal == SIGINT || signal == SIGTERM) {
            if (signal == SIGINT)
                spdlog::critical("Got SIGINT, stopping...");
            else
                spdlog::critical("Got SIGTERM, stopping...");
            stop();
            co_return;
        } else if (signal == SIGHUP) {
            // Reload configuration
            if (!policyFile.empty())
                reloadPathPolicy();
        } else if (signal == SIGUSR1) {
            printStatus(); // Print status to stdout
        }
    }
}

asio::awaitable<std::error_code> ScitraTun::tick()
{
    constexpr auto token = boost::asio::as_tuple(boost::asio::use_awaitable);
    while (!shouldExit) {
        eventTimer.expires_after(std::chrono::seconds(1));
        auto [ec] = co_await eventTimer.async_wait(token);
        if (ec) co_return ec;
        try {
            maintainFlowsAndSockets();
        } catch (const std::exception& e) {
            spdlog::error("Periodic maintenance failed: {}", e.what());
        } catch (...) {
            spdlog::error("Periodic maintenance failed");
        }
    }
    co_return ErrorCode::Ok;
}

// Periodic flow and socket cleanup.
void ScitraTun::maintainFlowsAndSockets()
{
    using namespace std::chrono;
    static const auto PMTU_TIMEOUT = hours(1);

    // Clear old PMTU cache entries
    const auto now = std::chrono::steady_clock::now();
    pmtu->clear(steady_clock::now() - PMTU_TIMEOUT);

    // Take a snapshot of the flow table to work on and start tracking flows
    // that arrive in the meantime.
    std::vector<std::pair<FlowID, std::shared_ptr<Flow>>> snapshot;
    {
        std::lock_guard lock(flowMutex);
        snapshot.assign(flows.begin(), flows.end());
        trackNewFlows = true;
    }
    // Ensure that tracking new flows is stopped when this function returns.
    struct TrackingGuard {
        ScitraTun& scitra;
        ~TrackingGuard() {
            std::lock_guard lock(scitra.flowMutex);
            scitra.trackNewFlows = false;
            scitra.newLocalEPs.clear();
        }
    } guard{*this};

    // Run maintainence on flows in the snapshot
    maintainFlowState(now, snapshot);

    // Maintain up-to-date paths using the snapshot.
    for (auto&& [id, flow] : snapshot) {
        if (flow->getType() == FlowType::Active) {
            pathCache->prefetch(id.src.isdAsn(), id.dst.isdAsn(),
            [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
                return beginPathQuery(cache, src, dst);
            });
        }
    }

    // Build index of all underlay endpoints used by Scitra flows.
    std::unordered_set<IPEndpoint> flowEPs;
    flowEPs.reserve(snapshot.size());
    for (const auto& [id, flow] : snapshot) {
        if (id.proto == hdr::ScionProto::SCMP)
            flowEPs.insert( // Special case for SCMP: Underlay socket uses DISPATCHER_PORT
                IPEndpoint(flow->getPublicAddr(publicIP, publicPrefixLen), DISPATCHER_PORT));
        else
            flowEPs.insert(flow->getPublicEp(publicIP, publicPrefixLen));
    }

    // Determine the set of underlay sockets that are no longer used.
    auto unused = getUnusedSockets(flowEPs);

    // Close unused sockets.
    std::unordered_set<IPEndpoint> closedEPs;
    if (!unused.empty()) {
        std::scoped_lock lock{socketMutex, flowMutex};
        trackNewFlows = false;
        std::ranges::sort(newLocalEPs);
        for (const auto& [localEp, socket] : unused) {
            auto i = sockets.find(localEp);
            if (i == sockets.end() || i->second != socket) continue;
            if (std::ranges::binary_search(newLocalEPs, localEp)) continue;
            spdlog::debug("Close socket {}", localEp);
            closedEPs.insert(localEp);
            socket->close();
            sockets.erase(i);
        }
    }

    // Close all flows connected to the closed sockets. They will be removed on
    // the next maintenance cycle.
    if (!closedEPs.empty()) {
        for (const auto& [id, flow]: snapshot) {
            if (!closedEPs.contains(flow->getPublicEp(publicIP, publicPrefixLen)))
                continue;
            if (flow->isMultipath()) {
                flow->lock().applyToSubflows([] (Flow& sf) {
                    sf.lock().close();
                }).close();
            } else {
                flow->lock().close();
            }
        }
    }
}

// Advance the state of flows in the snapshot and closed flows from the live
// flow table.
void ScitraTun::maintainFlowState(
    const std::chrono::steady_clock::time_point &now,
    std::vector<std::pair<FlowID, std::shared_ptr<Flow>>> &snapshot)
{
    using ClosedFlow = std::tuple<FlowID, std::shared_ptr<Flow>, std::uint32_t>;
    std::vector<ClosedFlow> closedFlows;
    std::vector<std::pair<IPEndpoint, std::uint16_t>> removedSubflows;

    // Advance flow states using the snapshot. Subflows are deleted immediately,
    // top-level flows are deleted later when flowMutex is locked.
    FlowState state = FlowState::CLOSED;
    for (auto& [id, flow] : snapshot) {
        if (flow->isMultipath()) {
            const auto port = flow->getLocalPort();
            flow->lock().removeSubflows([&] (Flow& sf) {
                sf.lock().getState(state).tick(now);
                if (state == FlowState::CLOSED) {
                    spdlog::debug("Remove subflowflow {} (bound to {})", id, sf.getTunEp());
                    removedSubflows.emplace_back(sf.getTunEp(), port);
                    return true;
                }
                return false;
            });
        }
        std::uint32_t token = 0;
        flow->lock().getMptcpToken(token).getState(state).tick(now);
        if (state == FlowState::CLOSED) {
            closedFlows.emplace_back(id, flow, token);
        }
    }

    // Delete closed flows from the live flow table and update the MPTCP tables.
    std::set<const Flow*> removed; // set of flows to be removed from snapshot
    if (!closedFlows.empty() || !removedSubflows.empty()) {
        std::lock_guard lock(flowMutex);
        for (const auto& [id, fl, token] : closedFlows) {
            auto i = flows.find(id);
            if (i == flows.end() || i->second != fl) {
                removed.insert(fl.get());
                continue; // already gone
            }
            fl->lock().getState(state);
            if (state != FlowState::CLOSED) continue; // flow had more packets in the meantime
            spdlog::debug("Remove flow {}", i->first);
            if (auto j = mpTokenMap.find(token); j != mpTokenMap.end() && j->second == fl)
                mpTokenMap.erase(j);
            flows.erase(i);
            removed.insert(fl.get());
        }
        for (const auto& [ep, port] : removedSubflows) {
            if (auto i = mpPortRemap.find(ep); i != mpPortRemap.end() && i->second == port)
                mpPortRemap.erase(i);
        }
    }
    // Remove flows from snapshot in one pass
    if (!removed.empty()) {
        std::erase_if(snapshot, [&] (const auto& rm) {
            return removed.contains(rm.second.get());
        });
    }
}

// Returns a list of underlay sockets that are no longer used by any flow or
// have a corresponding local socket.
auto ScitraTun::getUnusedSockets(const std::unordered_set<IPEndpoint>& flowEPs)
    -> std::vector<std::pair<generic::IPEndpoint, std::shared_ptr<Socket>>>
{
    // List local sockets so local Scitra endpoints that don't have a
    // corresponding socket anymore can be closed right away. Listing local
    // sockets can fail if we are out of file descriptors because we opened too
    // many sockets.
    std::vector<Inode> mySockets;
    std::vector<SocketInfo> udpSockets, tcpSockets;
    bool haveSockets = false;
    try {
        auto mySockets = getSocketInodes(32);
        std::ranges::sort(mySockets);
        auto udpSockets = getSocketsUdp6(32);
        auto tcpSockets = getSocketsTcp6(32);
        haveSockets = true;
    } catch (std::exception& e) {
        spdlog::error("Cannot list local sockets: {}", e.what());
    }

    // Build index of ports used by other applications on this machine.
    std::unordered_set<std::uint16_t> localCon;
    auto isMine = [&] (const SocketInfo& s) {
        return std::ranges::binary_search(mySockets, s.inode);
    };
    auto isBoundToTun = [&] (const SocketInfo& s) {
        return s.localAddr.isUnspecified() || s.localAddr == tunIP
            || std::ranges::find(extraIPs, s.localAddr) != extraIPs.end();
    };
    for (const auto& s : tcpSockets) {
        // Keep socket if there is a TCP socket using the same port Ignores
        // listening TCP sockets as server should use persistent port
        // forwarding.
        if (s.state != TCP_LISTEN && !isMine(s) && isBoundToTun(s)) {
            localCon.insert(s.localPort);
        }
    }
    for (const auto& s : udpSockets) {
        // Unconnected UDP sockets are not tracked and instead depend on flow
        // timeouts.
        if (!isMine(s) && isBoundToTun(s) && s.remoteAddr.isScion()) {
            localCon.insert(s.localPort);
        }
    }

    // Take snapshot of socket table
    std::vector<std::pair<generic::IPEndpoint, std::shared_ptr<Socket>>> snapshot;
    {
        std::shared_lock lock(socketMutex);
        snapshot.assign(sockets.begin(), sockets.end());
    }

    // Generate list of unused sockets.
    std::vector<std::pair<generic::IPEndpoint, std::shared_ptr<Socket>>> unused;
    for (auto& [localEp, socket] : snapshot) {
        if (socket->persistent()) {
            continue;
        }
        if (haveSockets && socket->local().host() == publicIP) {
            // Closing underlay sockets based on local sockets only makes sense
            // for local endpoints. If gateway modes is active, there may be
            // additional flows from other hosts in the local AS.
            const auto port = localEp.port();
            if (localCon.contains(port)) continue;
        }
        // Keep the socket if there is a flow that uses it.
        if (flowEPs.contains(localEp)) continue;
        unused.emplace_back(localEp, std::move(socket));
    }
    return unused;
}

std::error_code ScitraTun::translateIPtoScion(TunQueue& tun)
{
    using std::uint8_t;
    using std::uint16_t;
    using L4Type = PacketBuffer::L4Type;
    PacketBuffer pkt{std::pmr::vector<std::byte>(PACKET_BUFFER_SIZE)};

    while (!shouldExit) {
        auto ec = tun.recvPacket(pkt); // blocking
        if (ec) {
            if (ec == ErrorCondition::Cancelled) {
                break;
            } else if (ec != ErrorCondition::InvalidPacket) {
                spdlog::error("IP->SCION Error reading from TUN queue: {}", fmtError(ec));
            }
            continue;
        }

        const auto recvd = std::chrono::steady_clock::now();

        // Drop packets with unexpected source IP
        assert(pkt.ipValid == PacketBuffer::IPValidity::IPv6);
        if (!sameNetwork(pkt.ipv6.src, tunIP, mappedPrefixLen)
            && std::ranges::find(extraIPs, pkt.ipv6.src) == extraIPs.end()) {
            spdlog::debug("IP->SCION Packet dropped (source address {} not in {}/{})",
                pkt.ipv6.src, tunIP, mappedPrefixLen);
            continue;
        }

        // Pre-translation source on the TUN network side
        generic::IPEndpoint tunSrc(pkt.ipv6.src, pkt.l4SPort());
        std::uint16_t remappedSPort = 0;
        bool mpOutOfPaths = false;
        std::shared_ptr<Flow> flow;
        auto [verdict, port, nextHop] = translateEgress(pkt, scionSrcIP, srcPrefixLen,
            [&] (const ScIPAddress& src, const ScIPAddress& dst,
                uint16_t sport, uint16_t dport, hdr::ScionProto proto, uint8_t tc) {
            PathPtr path;
            std::uint16_t mtu = 0;
            ScIPAddress localAddr(localAS.isdAsn, src.host());
            FlowID flowid(localAddr, dst, sport, dport, proto);

            flow = getFlowEgress(pkt, flowid, tunSrc);
            remappedSPort = flowid.src.port();
            if (flow->isMultipath()) {
                flow = flow->getSubflowByAddr(tunSrc);
            }
            flow->lock().getPath(path);

            bool expiresSoon = false;
            auto now = std::chrono::system_clock::now();
            if (path) {
                auto ttl = path->expiry() - now;
                if (flow->getType() == FlowType::Active)
                    expiresSoon = ttl < ACTIVE_FLOW_MIN_PATH_LIFE;
                else
                    expiresSoon = ttl < PASSIVE_FLOW_MIN_PATH_LIFE;
            }

            if (!path || path->broken() || expiresSoon) {
                // Test for MP_JOIN as well because isMultipath() updates too late.
                if (flow->isMultipath() || (pkt.l4Valid == L4Type::TCP && pkt.tcp.optMask.MpJoin)) {
                    if (!path) {
                        // Ensure that MPTCP subflows have unique paths.
                        // Looking for the lead flow here is the inverse operation to
                        // flow = flow->getSubflowByAddr(tunSrc). We could keep a pointer to the
                        // lead flow from earlier, but this code path is invoked only once per
                        // subflow so probably not worth it.
                        if (auto leadFlow = findFlow(flowid); leadFlow) {
                            auto lock = leadFlow->lock();
                            std::vector<PathPtr> paths;
                            lock.getAllPaths(paths);
                            path = selectPathMulti(flowid, tc, paths);
                            if (!path) {
                                mpOutOfPaths = true;
                                spdlog::debug("IP->SCION Not enough paths to establish subflow {}",
                                    flowid);
                                return std::make_pair(Maybe<PathPtr>(
                                    Error(ScitraError::NotEnoughPaths)), (std::uint16_t)0);
                            }
                        } else {
                            spdlog::debug("IP->SCION Can't find lead flow for {}", flowid);
                            return std::make_pair(Maybe<PathPtr>(
                                Error(ScitraError::NoLeadFlow)), (std::uint16_t)0);
                        }
                    } else {
                        // MPTCP subflows can't reselect their paths
                        path = refreshPath(path);
                        if (path->broken() || (path->expiry() - now).count() < 0) {
                            spdlog::debug("IP->SCION Path of MPTCP subflow {} is broken", flowid);
                            return std::make_pair(Maybe<PathPtr>(
                                Error(ScitraError::SubflowBroken)), (std::uint16_t)0);
                        }
                    }
                    spdlog::debug("Selected path for {} (subflow bound to {}): {}",
                        flowid, tunSrc, *path, mtu);
                } else {
                    if (auto p = selectPath(flowid, tc); isError(p)) {
                        if (p.error() != ErrorCondition::Pending)
                            spdlog::error("Error in path selector for {}: {}",
                                flowid, fmtError(p.error()));
                        return std::make_pair(p, (std::uint16_t)0);
                    } else if (*p == nullptr) {
                        spdlog::info("No paths for {}", flowid);
                        return std::make_pair(p, (std::uint16_t)0);
                    } else {
                        path = *p;
                        spdlog::debug("Selected path for {}: {}", flowid, *path);
                    }
                }
                mtu = pmtu->getMtu(dst.host(), *path, recvd);
                spdlog::debug("Path {} has MTU of {} octets", *path, mtu);
            } else {
                mtu = pmtu->getMtu(dst.host(), *path, recvd);
            }
            flow->lock().setPath(path);
            return std::make_pair(Maybe<PathPtr>(std::move(path)), mtu);
        });

        if (verdict == Verdict::Pass) {
            // MPTCP: Remap source port
            if (remappedSPort && port != remappedSPort) {
                pkt.l4UpdateChecksum(remappedSPort, pkt.tcp.sport);
                pkt.tcp.sport = remappedSPort;
                port = remappedSPort;
            }
            if (xlatUnderlay) {
                // Rewrite underlay IP prefix from mappedIP to to publicIP
                // (underlay translation implies that we have an IPv6 header)
                pkt.ipv6.src = translatePrefix(tunSrc.host(), publicIP, publicPrefixLen);
                if (pkt.sci.dst.isdAsn() == localAS.isdAsn) {
                    // Use AS-internal addresses directly for intra-AS packets
                    pkt.sci.src = ScIPAddress(pkt.sci.src.isdAsn(), pkt.ipv6.src);
                    pkt.ipv6.dst = translatePrefix(pkt.sci.dst.host(), publicIP, publicPrefixLen);
                    nextHop = generic::IPEndpoint(pkt.ipv6.dst, nextHop.port());
                }
            }
            if (auto socket = getSocket(IPEndpoint(pkt.ipSrcAddress(), port)); socket) {
                assert(flow);
                flow->lock()
                    .updateStateEgress(pkt, recvd)
                    .countEgress(1, (std::uint32_t)pkt.payload().size());
                auto nh = generic::toUnderlay<asio::ip::udp::endpoint>(nextHop);
                auto ec = socket->sendPacket(pkt, nh, recvd); // non-blocking
                if (ec) {
                    if (ec == ErrorCondition::WouldBlock) {
                        spdlog::debug(
                            "IP->SCION Send queue full, packet to next hop '{}' dropped", nh);
                    } else if (ec == std::errc::message_size) {
                        // MTU to next hop is lower than expected AS-internal MTU. Fall back to
                        // minimum safe MTU. The discovered MTU could be read from the socket's
                        // error queue, but it would be difficult to assign it to the right paths.
                        spdlog::warn("IP->SCION Translated packet too big to send to next hop '{}'."
                            " Falling back to minimum safe MTU. Consider setting --underlay-mtu"
                            " to a more conservative value.",
                            nh);
                        pmtu->updateMtu(pkt.sci.dst.host(), pkt.path,
                            nextHop.host().is4() ? SAFE_MTU_IPV4 : SAFE_MTU_IPV6);
                    } else {
                        spdlog::error("IP->SCION Error sending packet to next hop '{}': {}",
                            nh, fmtError(ec));
                    }
                }
            } else {
                spdlog::info("IP->SCION Closing orphaned flow for local end point {}",
                    IPEndpoint(pkt.ipSrcAddress(), port));
                flow->lock().close();
            }
        } else if (verdict == Verdict::Return) {
            spdlog::debug("IP->SCION Return packet to local sender");
            auto ec = tun.sendPacket(pkt); // non-blocking
            if (ec) spdlog::error("IP->SCION Error sending packet to TUN: {}", fmtError(ec));
        } else if (mpOutOfPaths) {
            resetMptcpSubflow(flow, pkt, tun, recvd);
        } else {
            spdlog::debug("IP->SCION Packet dropped");
        }
        DBG_TIME_END(tun.lastRx, egrTicks, egrSamples);
    }
    return ScitraError::Cancelled;
}

// Reply to an MPTCP subflow SYN from localhost by resetting the subflow.
// Reset reason is given as lack of resources.
std::error_code ScitraTun::resetMptcpSubflow(
    const std::shared_ptr<Flow>& flow, PacketBuffer& pkt,
    TunQueue& tun, const std::chrono::steady_clock::time_point& recvd)
{
    using std::swap;

    swap(pkt.tcp.sport, pkt.tcp.dport);
    pkt.tcp.ack = pkt.tcp.seq + (std::uint32_t)pkt.payload().size() + 1; // ACK the SYN
    pkt.removePayload();
    pkt.tcp.flags = hdr::TCP::Flags::RST | hdr::TCP::Flags::ACK;
    pkt.tcp.seq = pkt.tcp.window = pkt.tcp.urgptr = 0;
    pkt.tcp.optMask = {};
    pkt.tcp.optMask.MpRst = 1;
    pkt.tcp.options.mpRst.flags = hdr::TcpMpRstOpt::Flags{};
    pkt.tcp.options.mpRst.reason = hdr::TcpMpRstOpt::Reason::LackOfResources;

    pkt.scionValid = false;
    swap(pkt.ipv6.src, pkt.ipv6.dst);
    pkt.ipv6.plen = (std::uint16_t)pkt.tcp.size();

    pkt.tcp.chksum = 0;
    pkt.tcp.chksum = hdr::details::internetChecksum(pkt.payload(),
        pkt.ipv6.checksum(pkt.ipv6.plen) + pkt.tcp.checksum());

    assert(flow);
    flow->lock().updateStateIngress(pkt, recvd);
    auto ec = tun.sendPacket(pkt); // non-blocking
    if (ec) spdlog::error("IP->SCION Error sending packet to TUN: {}", fmtError(ec));
    return ec;
}

asio::awaitable<std::error_code> ScitraTun::translateScionToIP(
    SocketWorker& worker, std::shared_ptr<Socket> socket)
{
    using L4Type = PacketBuffer::L4Type;

    // If translateScionToIP is ever spawned from the socket worker thread, it
    // would begin execution inline (dispatch semantics) and could collide with
    // the original coroutine's use of shared thread resources like the packet
    // receive buffer. Suspending the new coroutine immediately after creation
    // with asio::post prevents this.
    co_await asio::post(worker.ioCtx, asio::use_awaitable);

    // pkt is shared with outer sockets and may be invalided while this
    // coroutine is suspended
    PacketBuffer& pkt = worker.rxBuffer;
    asio::ip::udp::endpoint from;

    while (socket->isOpen()) {
        auto ec = co_await socket->recvPacket(pkt, from);
        if (ec) {
            if (ec == std::errc::bad_file_descriptor || ec == std::errc::operation_canceled) {
                break;
            } else if (ec != ErrorCondition::StunReceived && ec != ErrorCondition::InvalidPacket) {
                spdlog::error("SCION->IP Error reading from socket: {}", fmtError(ec));
            }
            continue;
        }

        const auto recvd = std::chrono::steady_clock::now();

        // Packet Validation: Local socket port must match inner L4 header
        // destination port. If the inner L4 header does not contain a port, the
        // packet must have been received at the dispatcher port.
        if (pkt.l4DPort(DISPATCHER_PORT) != socket->local().port()) {
            spdlog::debug("SCION->IP Destination port validation failed");
            continue;
        }
        if (socket->local().port() == DISPATCHER_PORT && pkt.l4Valid != L4Type::SCMP) {
            spdlog::debug("SCION->IP Non-SCMP packet at dispatcher port");
            continue;
        }

        // Packet Validation: AS-internal traffic source must match source
        // host address in the SCION header.
        if (pkt.path.empty()) {
            auto src = generic::toGenericEp(from);
            if (pkt.sci.src.host() != src.host()) {
                spdlog::debug("SCION->IP AS-internal packet source address validation failed");
                continue;
            }
            if (pkt.l4SPort(DISPATCHER_PORT) != src.port()) {
                spdlog::debug("SCION->IP AS-internal packet source port validation failed");
                continue;
            }
            if (xlatUnderlay) {
                // Pretend the packet came from a SCION-mapped address instead
                // of the AS-internal SCION host address.
                pkt.sci.src = ScIPAddress(
                    pkt.sci.src.isdAsn(),
                    translatePrefix(pkt.sci.src.host(), mappedIP, mappedPrefixLen));
            }
        }

        // Handle SCMP
        if (pkt.l4Valid == L4Type::SCMP) {
            pathCache->handleScmp(pkt.sci.src, pkt.path, pkt.scmp.msg, pkt.payload());
        }

        // Check if the packet belongs to a known MPTCP subflow. If so,
        // find the local IP (assigned to the TUN interface) that is used
        // to identify the subflow in MPTCP.
        bool pathReversed = false;
        unsigned int prefixLen = mappedPrefixLen;
        std::shared_ptr<Flow> flow;
        FlowID flowid(Igr, pkt);
        generic::IPEndpoint tunEp(tunIP, pkt.l4DPort());
        if (!extraIPs.empty()) {
            if (flow = findFlow(FlowID(Igr, pkt)); flow) {
                if (flow->isMultipath()) {
                    if (auto ec = pkt.path.reverseInPlace(); ec) {
                        spdlog::debug("SCION->IP Reversing path failed");
                        continue;
                    }
                    pathReversed = true;
                    auto sf = flow->getSubflowByPath(pkt.path, extraIPs);
                    if (!sf) {
                        spdlog::debug("SCION->IP Can't accept subflow,"
                            " because we don't have enough addresses");
                        if (pkt.l4Valid == L4Type::TCP) {
                            if (pkt.tcp.flags[hdr::TCP::Flags::SYN]) {
                                rejectMptcpSubflow(*socket, flow, pkt, from, recvd);
                            }
                        }
                        continue;
                    }
                    flow = sf;
                    tunEp = flow->getTunEp();
                    // If this flow uses an "extra" IP, translation must
                    // completely replace the original destination address.
                    if (tunEp.host() != tunIP) prefixLen = REPLACE_ADDRESS;
                }
            }
        }

        // Attempt translation
        auto verdict = translateIngress(pkt, mappedIP, tunEp.host(), prefixLen,
            [&] (const hdr::SCION& sci, RawPath& rp)
            {
                if (!pathReversed) {
                    if (auto ec = rp.reverseInPlace(); ec) return (std::uint16_t)1280;
                    pathReversed = true;
                }
                return pmtu->getMtu(sci.src.host(), rp, std::chrono::steady_clock::now());
            }
        );
        if (verdict == Verdict::Pass) {
            if (!flow) flow = getFlowIngress(flowid, tunEp);
            // Learn the connection token for additional subflows
            if (!extraIPs.empty() && pkt.l4Valid == L4Type::TCP) {
                if (pkt.tcp.optMask.MpCapable) {
                    auto& cap = pkt.tcp.options.mpCap;
                    if (cap.fieldMask.receiverKey) {
                        auto senderToken = scion::scitra::sha256_trunc(cap.senderKey);
                        spdlog::debug("MPTCP connection {} has receiver token {:08x} (key {})",
                            flowid, senderToken, cap.senderKey);
                        std::lock_guard lock(flowMutex);
                        mpTokenMap[senderToken] = flow;
                        flow->lock().setMptcpToken(senderToken);
                    }
                }
            }
            // Update flow state
            {
                auto proxy = flow->lock();
                proxy
                    .updateStateIngress(pkt, recvd)
                    .countIngress(1, (std::uint32_t)pkt.payload().size());
                if (bool updatePath = false; proxy.acceptsPassivePath(updatePath), updatePath) {
                    if (!pathReversed) {
                        if (auto ec = pkt.path.reverseInPlace(); ec)
                            spdlog::debug("SCION->IP Reversing path failed");
                        else
                            pathReversed = true;
                    }
                    if (pathReversed)
                        proxy.updatePassivePath(pkt.path, generic::toGenericEp(from));
                }
            }
            // MPTCP: Remap destination port
            if (pkt.l4Valid == L4Type::TCP && pkt.tcp.dport != tunEp.port()) {
                auto dport = tunEp.port();
                pkt.l4UpdateChecksum(dport, pkt.tcp.dport);
                pkt.tcp.dport = dport;
            }
            auto queue = flow->getSendQueue((std::uint32_t)tunQueues.size());
            auto ec = tunQueues[queue].sendPacket(pkt); // non-blocking
            if (ec) {
                if (ec == ErrorCondition::WouldBlock) {
                    spdlog::debug("SCION->IP TUN queue {} full, packet dropped", queue);
                } else {
                    spdlog::error("SCION->IP Error sending packet to TUN (queue {}): {}",
                        queue, fmtError(ec));
                }
            }
        } else {
            spdlog::debug("SCION->IP Packet dropped");
        }
        DBG_TIME_END(socket->lastRx, igrTicks, igrSamples);
    }
    co_return ScitraError::Cancelled;
}

// Reply to an MPTCP subflow SYN from a remote SCION host by resetting the
// subflow. Assumes that the path has already been reversed.
std::error_code ScitraTun::rejectMptcpSubflow(
    Socket& socket,
    const std::shared_ptr<Flow>& flow,
    PacketBuffer& pkt,
    const boost::asio::ip::udp::endpoint& nh,
    const std::chrono::steady_clock::time_point& recvd)
{
    using std::swap;

    assert(flow);
    auto fl = flow->lock();
    fl.updateStateIngress(pkt, recvd);

    swap(pkt.tcp.sport, pkt.tcp.dport);
    pkt.tcp.ack = pkt.tcp.seq + (std::uint32_t)pkt.payload().size() + 1; // ACK the SYN
    pkt.removePayload();
    pkt.tcp.flags = hdr::TCP::Flags::RST | hdr::TCP::Flags::ACK;
    pkt.tcp.seq = pkt.tcp.window = pkt.tcp.urgptr = 0;
    pkt.tcp.optMask = {};
    pkt.tcp.optMask.MpRst = 1;
    pkt.tcp.options.mpRst.flags = hdr::TcpMpRstOpt::Flags{};
    pkt.tcp.options.mpRst.reason = hdr::TcpMpRstOpt::Reason::Prohibited;

    swap(pkt.sci.dst, pkt.sci.src);
    pkt.sci.plen = (std::uint16_t)pkt.tcp.size();

    pkt.tcp.chksum = 0;
    pkt.tcp.chksum = hdr::details::internetChecksum(pkt.payload(),
        pkt.sci.checksum(pkt.sci.plen, pkt.sci.nh) + pkt.tcp.checksum());

    fl.updateStateEgress(pkt, recvd);
    auto ec = socket.sendPacket(pkt, nh, recvd); // non-blocking
    if (ec) {
        spdlog::error("IP->SCION Error sending packet to next hop '{}': {}", nh, fmtError(ec));
        return ec;
    }
    return ErrorCode::Ok;
}

// Spawns a co-routine that queries paths to the given destination.
std::error_code ScitraTun::beginPathQuery(SharedPathCache& cache, IsdAsn src, IsdAsn dst)
{
    using namespace scion::daemon;
    asio::co_spawn(grpcIoCtx, [this, src, dst] () -> asio::awaitable<void> {
        std::vector<PathPtr> paths;
        auto flags = PathReqFlags::Refresh | PathReqFlags::AllMetadata;
        co_await daemon.rpcPathsAsync(src, dst, flags, std::back_inserter(paths));
        pathCache->store(src, dst, paths);
    }, asio::detached);
    return ErrorCode::Pending;
}

// Returns possible paths for the given flow. May initiate an asynchronous path
// query if there are no cached paths.
Maybe<std::vector<PathPtr>> ScitraTun::getPathsForFlow(const FlowID& flowid, std::uint8_t tc)
{
    auto paths = pathCache->lookup(localAS.isdAsn, flowid.dst.isdAsn(),
        [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
            return beginPathQuery(cache, src, dst);
        }
    );

    if (paths) {
        if (auto policy = pathPolicy.load()) {
            auto filtered = policy->apply(flowid.src, flowid.dst, flowid.proto, tc, *paths);
            paths->resize(filtered.size());
        }
    }
    return paths;
}

// Find a newer version of the same path, i.e. a path with the same hop sequence
// but more up-to-date timestamps and MACs. May return `path` if no newer path
// is available.
PathPtr ScitraTun::refreshPath(const PathPtr& path)
{
    auto paths = pathCache->lookup(path->firstAS(), path->lastAS(),
        [this] (SharedPathCache& cache, IsdAsn src, IsdAsn dst) {
            return beginPathQuery(cache, src, dst);
        }
    );

    if (paths) {
        for (const auto& candidate : *paths) {
            if (*candidate == *path) return candidate;
        }
    }
    return path;
}

// Select a new path from scratch.
Maybe<PathPtr> ScitraTun::selectPath(const FlowID& flowid, std::uint8_t tc)
{
    auto paths = getPathsForFlow(flowid, tc);
    if (paths) {
        for (auto& path : *paths) {
            if (!path->broken()) return path;
        }
        return nullptr; // all paths have failed
    } else {
        return propagateError(paths);
    }
}

// Select a new path that is not contained in `others`. Prefers paths that have
// the least overlap with the paths in `others`. May return nullptr.
PathPtr ScitraTun::selectPathMulti(
    const FlowID& flowid, std::uint8_t tc, const std::span<PathPtr>& others)
{
    auto paths = getPathsForFlow(flowid, tc);
    if (!paths) return nullptr;

    // Find path with the least overlap to other subflows
    float minOverlap = std::numeric_limits<float>::infinity();
    PathPtr best = nullptr;
    for (auto& path : *paths) {
        bool reject = false;
        float overlap = 0.0f;
        for (auto& other : others) {
            if (path->digest() == other->digest() && equalHops(*path, *other)) {
                reject = true; // path already in use by a different subflow
                break;
            } else {
                if (auto over = path->overlap(*other); over)
                    overlap += (float)over->first / (float)over->second;
                else
                    overlap += 1.0f; // assume full overlap if no other data is available
            }
        }
        if (!reject) {
            if (overlap == 0.0f) {
                return path;
            } else if (overlap < minOverlap) {
                minOverlap = overlap;
                best = path;
            }
        }
    }
    return best;
}

void ScitraTun::printStatus()
{
    const auto now = std::chrono::steady_clock::now();
    const auto date = std::chrono::system_clock::now();
    std::cout << std::format("### Scitra-TUN Flows {:%F %T} ###\n", date);

    for (auto& flow : exportFlows(false)) {
        if (!flow.flags[FlowInfo::Flags::Multipath]) {
            auto proto = protoToString((int)flow.tuple.proto);
            std::cout << std::format(
                "{} -> {} [{}] class {} tun {} underlay {} port {} type {} state {} time {:%M:%S}",
                flow.tuple.src,
                flow.tuple.dst,
                proto,
                flow.tc,
                flow.boundToTun,
                flow.boundToPublic,
                flow.boundToPort,
                toString(flow.type),
                toString(flow.state),
                now - flow.lastUsed
            );
        } else if (flow.tuple.proto == scion::hdr::ScionProto::TCP) {
            std::cout << std::format(
                "{} -> {} [{}] class {} tun {} underlay {} port {} type {} state {} token {:08x}"
                " time {:%M:%S}",
                flow.tuple.src,
                flow.tuple.dst,
                "MPTCP",
                flow.tc,
                flow.boundToTun,
                flow.boundToPublic,
                flow.boundToPort,
                toString(flow.type),
                toString(flow.state),
                flow.mptcpRemoteToken,
                now - flow.lastUsed
            );
        }
        if (flow.path)
            std::cout << std::format(" path {} mtu {}", *flow.path, flow.mtu);
        std::cout << std::format(" tx_pkts {} tx_bytes {} rx_pkts {} rx_bytes {}",
            flow.counters.pktsEgress, flow.counters.bytesEgress,
            flow.counters.pktsIngress, flow.counters.bytesIngress);
        std::cout << '\n';
    }

    std::cout << std::format("### Scitra-TUN Flows End {:%F %T} ###\n", date);
    std::cout << std::flush;
}
