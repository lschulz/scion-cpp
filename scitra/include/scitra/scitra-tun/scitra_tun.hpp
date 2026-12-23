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

#pragma once

#include "scitra/packet.hpp"
#include "scitra/translator.hpp"
#include "scitra/scitra-tun/cli_args.hpp"
#include "scitra/scitra-tun/flow.hpp"
#include "scitra/scitra-tun/netlink.hpp"
#include "scitra/scitra-tun/socket.hpp"
#include "scitra/scitra-tun/tun.hpp"

#include "scion/asio/addresses.hpp"
#include "scion/daemon/co_client.hpp"
#include "scion/path/policy.hpp"
#include "scion/path/shared_cache.hpp"
#include "scion/scmp/path_mtu.hpp"

#include <boost/asio.hpp>
#include <boost/container/flat_map.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace asio = boost::asio;
using namespace scion;
using namespace scion::scitra;


#if PERF_DEBUG == 1
// Performance profiling and debugging data.
struct DbgPerformance
{
    std::uint32_t egrSamples;
    std::uint32_t igrSamples;
    std::uint64_t egrNanoSec;
    std::uint64_t igrNanoSec;
};
#endif // PERF_DEBUG

struct FlowInfo
{
    enum class Flags : int
    {
        Multipath = 1,
    };
    using FlagSet = scion::details::FlagSet<Flags>;

    FlowID tuple;
    FlagSet flags;
    FlowType type;
    FlowState state;
    std::uint8_t tc;
    generic::IPAddress boundToTun;
    generic::IPAddress boundToPublic;
    std::uint16_t boundToPort;
    std::uint32_t mptcpRemoteToken;
    FlowCounters counters;
    std::chrono::steady_clock::time_point lastUsed;
    scion::PathPtr path;
    std::uint16_t mtu;
};

inline FlowInfo::FlagSet operator|(FlowInfo::Flags lhs, FlowInfo::Flags rhs)
{
    return FlowInfo::FlagSet(lhs) | rhs;
}

class ScitraTun
{
private:
    // ASIO IO context for timers and signal handers.
    asio::io_context ioCtx;
    // All threads started directly by Scitra-TUN.
    std::vector<std::thread> threads;
    // Socket worker thread contexts.
    std::vector<std::unique_ptr<SocketWorker>> workers;
    // Atomic flag that indicates when the application is in the teardown phase.
    std::atomic<bool> shouldExit = true;
    // Custom signal handling is implemented through ASIO.
    asio::signal_set signals;
    // Timer that starts bookkeeping tasks in regular intervals.
    asio::steady_timer eventTimer;

    // ASIO IO context for gRPC. gRPC has it's own event loop, so a separate
    // context is needed.
    agrpc::GrpcContext grpcIoCtx;
    // Work guard that keeps grpcIoCtx running even when there are no RPCs in
    // progress.
    asio::executor_work_guard<typename agrpc::GrpcContext::executor_type> grpcWorkGuard;
    // gRPC connection to SCION daemon.
    scion::daemon::CoGrpcDaemonClient daemon;
    // Local AS information.
    scion::daemon::AsInfo localAS;

    // Mode selector
    const Mode mode;
    // Allow IPv6 underlay addresses without a SCION-mapped prefix.
    const bool xlatUnderlay;
    // Whether to accept SCMP packets at the dispatcher port.
    const bool enableScmpDispatch;

    // Public underlay IP address used by SCION. Can be an IPv4 or IPv6 address.
    generic::IPAddress publicIP;
    // Prefix length of publicIP.
    unsigned int publicPrefixLen = REPLACE_ADDRESS;

    // SCION-mapped publicIP. Must be an IPv6 address.
    generic::IPAddress mappedIP;
    // IPv6 address of the TUN interface. Must be an IPv6 address. May be equal
    // to mappedIP.
    generic::IPAddress tunIP;
    // Prefix length of mappedIP and tunIP.
    unsigned int mappedPrefixLen = REPLACE_ADDRESS;

    // Source host address in outgoing SCION packets. Equal to either publicIP
    // or mappedIP.
    generic::IPAddress scionSrcIP;
    // Prefix length of scionSrcIP.
    unsigned int srcPrefixLen = REPLACE_ADDRESS;

    // Additional IPv6 addresses of the TUN interface that provide additional
    // endpoints to MPTCP.
    std::vector<generic::IPAddress> extraIPs;
    // Name of the network interface used for SCION communication.
    std::string netDevice;
    // Name of the TUN interface.
    std::string tunDevice;
    // Endpoints whose underlay sockets are always open.
    std::vector<generic::IPEndpoint> forwardedPorts;

    // Configured number of queues in the TUN interface.
    const std::uint32_t configQueues;
    // Configured number of socket worker threads.
    const std::uint32_t configThreads;

    // Queues of the TUN interface
    std::vector<TunQueue> tunQueues;

    // Mutex that must be locked when accessing `sockets`
    mutable std::shared_mutex socketMutex;
    // UDP sockets for communication with border routers and other SCION hosts.
    // Indexed by local endpoint.
    std::map<generic::IPEndpoint, std::shared_ptr<Socket>> sockets;

    // Mutex that must be locked while accessing `flows`, `mpTokenMap`,
    // `mpPortRemap`, `trackNewFlows`, or `newFlows`.
    mutable std::mutex flowMutex;
    // Active flows/connections using the translator. Indexed by flow ID.
    std::unordered_map<FlowID, std::shared_ptr<Flow>> flows;
    // Mapping of MPTCP remote connection token to lead flow.
    boost::container::flat_map<std::uint32_t, std::shared_ptr<Flow>> mpTokenMap;
    // MPTCP source port remapping table.
    boost::container::flat_map<generic::IPEndpoint, std::uint16_t> mpPortRemap;
    // While periodic maintenance runs without holding flowMutex, trackNewFlows
    // is true and newLocalEPs records new flows that arrived in the meantime.
    bool trackNewFlows = false;
    std::vector<generic::IPEndpoint> newLocalEPs;

    std::filesystem::path policyFile;
    std::atomic<std::shared_ptr<path_policy::PolicySet>> pathPolicy;
    std::unique_ptr<scion::SharedPathCache> pathCache;
    std::unique_ptr<scion::PathMtuDiscoverer<>> pmtu;

    // Debug
#if PERF_DEBUG == 1
    mutable std::atomic<std::uint32_t> egrSamples;
    mutable std::atomic<std::uint32_t> igrSamples;
    mutable std::atomic<std::uint64_t> egrTicks;
    mutable std::atomic<std::uint64_t> igrTicks;
#endif // PERF_DEBUG

public:
    ScitraTun(const Arguments& args);
    ScitraTun(const ScitraTun&) = delete;
    ScitraTun(ScitraTun&&) = delete;
    ScitraTun operator=(const ScitraTun&) = delete;
    ScitraTun operator=(ScitraTun&&) = delete;
    ~ScitraTun();

    /// \brief Start the worker threads.
    void run();

    /// \brief Signal all threads to stop.
    void stop();

    /// \brief Poll whether the translator is still running.
    bool running() const { return !shouldExit; }

    /// \brief Block and join with worker threads when done.
    void join();

    ScIPAddress getHostAddress() const
    {
        return ScIPAddress(localAS.isdAsn, publicIP);
    }

    Mode getMode() const { return mode; }
    generic::IPAddress getMappedAddress() const { return mappedIP; }
    unsigned int getMappedPrefixLength() const { return mappedPrefixLen; }
    generic::IPAddress getTunAddress() const { return tunIP; }
    std::string_view getPublicIfaceName() const { return netDevice; }
    std::string_view getTunName() const { return tunDevice; }
    std::span<const generic::IPEndpoint> getForwardedPorts() const { return forwardedPorts; }

    /// \brief Start refreshing paths to `dst` now. Returns immediately without
    /// blocking.
    void refreshPaths(IsdAsn dst);

    /// \brief Returns all paths available to a flow taking the path policy into
    /// account. If the requests flow does not exist, returns an empty list.
    std::vector<PathPtr> getPaths(const FlowID& flowid, std::uint8_t tc) const;

    /// \brief Override the path of a flow. Has no effect on passive flows where
    /// the remote hosts selects the path, and on MPTCP flows.
    void overrideFlowPath(const FlowID& flowid, PathPtr path);

    /// \brief Remove a flow immediately.
    void removeFlow(const FlowID& flowid);

#if PERF_DEBUG == 1
    DbgPerformance getDebugInfo() const
    {
        return {
            egrSamples.exchange(0),
            igrSamples.exchange(0),
            egrTicks.exchange(0),
            igrTicks.exchange(0),
        };
    }
#endif // PERF_DEBUG

    std::vector<FlowInfo> exportFlows(bool resetCounters) const;

    /// \brief Load a path policy.
    std::error_code loadPathPolicy(const std::filesystem::path& path);

    /// \brief Reload the most recently loaded policy file.
    std::error_code reloadPathPolicy();

private:
    SocketWorker& scheduleSocket();
    Maybe<std::shared_ptr<Socket>> openSocket(const generic::IPEndpoint& localEp, bool persistent);
    std::shared_ptr<Socket> getSocket(const generic::IPEndpoint& localEp);
    std::shared_ptr<Flow> getFlowEgress(
        const PacketBuffer& pkt, FlowID& id, const generic::IPEndpoint& localEp);
    std::shared_ptr<Flow> getFlowIngress(const FlowID& id, const generic::IPEndpoint& localEp);
    void insertFlow(const FlowID& id, const std::shared_ptr<Flow>& flow);
    std::shared_ptr<Flow> findFlow(const FlowID& id);

    asio::awaitable<void> signalHandler();
    asio::awaitable<std::error_code> tick();

    void maintainFlowsAndSockets();
    void maintainFlowState(
        const std::chrono::steady_clock::time_point &now,
        std::vector<std::pair<FlowID, std::shared_ptr<Flow>>> &snapshot);
    auto getUnusedSockets(const std::unordered_set<generic::IPEndpoint>& flowEPs)
        -> std::vector<std::pair<generic::IPEndpoint, std::shared_ptr<Socket>>>;

    std::error_code translateIPtoScion(TunQueue& tun);
    asio::awaitable<std::error_code> translateScionToIP(
        SocketWorker& worker, std::shared_ptr<Socket> socket);

    std::error_code resetMptcpSubflow(
        const std::shared_ptr<Flow>& flow, PacketBuffer& pkt,
        TunQueue& tun, const std::chrono::steady_clock::time_point& recvd);
    std::error_code rejectMptcpSubflow(
        Socket& socket, const std::shared_ptr<Flow>& flow, PacketBuffer& pkt,
        const boost::asio::ip::udp::endpoint& nh,
        const std::chrono::steady_clock::time_point& recvd);

    std::error_code beginPathQuery(SharedPathCache& cache, IsdAsn src, IsdAsn dst);
    Maybe<std::vector<PathPtr>> getPathsForFlow(const FlowID& flowid, std::uint8_t tc);
    PathPtr refreshPath(const PathPtr& path);
    Maybe<PathPtr> selectPath(const FlowID& flowid, std::uint8_t tc);
    PathPtr selectPathMulti(
        const FlowID& flowid, std::uint8_t tc, const std::span<PathPtr>& others);
    void printStatus();
};
