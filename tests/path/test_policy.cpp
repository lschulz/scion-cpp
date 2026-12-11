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

#include "scion/daemon/client.hpp"
#include "scion/path/path_meta.hpp"
#include "scion/path/path.hpp"
#include "scion/path/policy.hpp"

#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "utilities.hpp"

extern std::filesystem::path TEST_BASE_PATH;

TEST(PathPolicy, TrafficMatcherWildcards)
{
    using namespace scion;
    using namespace scion::path_policy;

    auto src = unwrap(ScIPEndpoint::Parse("[1-64512,::1]:52000"));
    auto dst = unwrap(ScIPEndpoint::Parse("[1-64513,127.0.0.1]:443"));

    auto m = TrafficMatcher("[0-0,::]:0", "0-0", hdr::ScionProto{0}, 0);
    EXPECT_TRUE(m.match(src, dst, hdr::ScionProto::UDP, 0));
    m = TrafficMatcher("0-0,0.0.0.0", "0-0,0", hdr::ScionProto{0}, 0);
    EXPECT_TRUE(m.match(src, dst, hdr::ScionProto::UDP, 0));

    m = TrafficMatcher("1-0", "0-64513", hdr::ScionProto{0}, 0);
    EXPECT_TRUE(m.match(src, dst, hdr::ScionProto::UDP, 0));
    EXPECT_FALSE(m.match(dst, src, hdr::ScionProto::UDP, 0));

    m = TrafficMatcher("[0-0,0]:52000", "[0-0,0]:443", hdr::ScionProto{0}, 0);
    EXPECT_TRUE(m.match(src, dst, hdr::ScionProto::UDP, 0));
    EXPECT_FALSE(m.match(dst, src, hdr::ScionProto::UDP, 0));

    m = TrafficMatcher("[1-64512,0]", "[0-0,127.0.0.1]:0", hdr::ScionProto{0}, 0);
    EXPECT_TRUE(m.match(src, dst, hdr::ScionProto::UDP, 0));
    EXPECT_FALSE(m.match(dst, src, hdr::ScionProto::UDP, 0));

    m = TrafficMatcher("[1-64512,0]", "[1-64513,0]:443", hdr::ScionProto{0}, 0);
    EXPECT_TRUE(m.match(src, dst, hdr::ScionProto::UDP, 0));
    EXPECT_FALSE(m.match(
        unwrap(ScIPEndpoint::Parse("[1-64513,::1]:32000")),
        unwrap(ScIPEndpoint::Parse("[1-64512,127.0.0.1]:4430")),
        hdr::ScionProto::UDP, 0));
}

TEST(PathPolicy, TrafficMatcherInvalid)
{
    using namespace scion;
    using namespace scion::path_policy;

    EXPECT_THROW(
        TrafficMatcher(",", "0-0", hdr::ScionProto{0}, 0),
        ParserError);
    EXPECT_THROW(
        TrafficMatcher("[1-x,::]:0", "0-0", hdr::ScionProto{0}, 0),
        ParserError);
    EXPECT_THROW(
        TrafficMatcher("[1-1,:::]:0", "0-0", hdr::ScionProto{0}, 0),
        ParserError);
}

TEST(PathPolicy, TrafficMatcherMatch)
{
    using namespace scion;
    using namespace scion::path_policy;

    TrafficMatcher m(
        ScIPEndpoint(),
        unwrap(ScIPEndpoint::Parse("[1-64513,::1]:443")),
        hdr::ScionProto::TCP,
        0
    );

    EXPECT_TRUE(m.match(
        unwrap(ScIPEndpoint::Parse("[1-64512,::1]:52000")),
        unwrap(ScIPEndpoint::Parse("[1-64513,::1]:443")),
        hdr::ScionProto::TCP,
        1
    ));
    EXPECT_FALSE(m.match(
        unwrap(ScIPEndpoint::Parse("[1-64512,::1]:52000")),
        unwrap(ScIPEndpoint::Parse("[1-64513,::1]:443")),
        hdr::ScionProto::UDP,
        0
    ));
}

TEST(PathPolicy, HopPredicateParse)
{
    using namespace scion;
    using namespace scion::path_policy;

    auto hp = HopPredicate::Parse("0");
    ASSERT_TRUE(hp.has_value());
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(1)), 1, 1));

    hp = HopPredicate::Parse("1");
    ASSERT_TRUE(hp.has_value());
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(1)), 1, 1));
    EXPECT_FALSE(hp->match(IsdAsn(Isd(2), Asn(1)), 1, 1));

    hp = HopPredicate::Parse("1-1");
    ASSERT_TRUE(hp.has_value());
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(1)), 1, 1));
    EXPECT_FALSE(hp->match(IsdAsn(Isd(1), Asn(2)), 1, 1));

    hp = HopPredicate::Parse("1-ff00:0:1");
    ASSERT_TRUE(hp.has_value());
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 1, 1));
    EXPECT_FALSE(hp->match(IsdAsn(Isd(1), Asn(2)), 1, 1));

    hp = HopPredicate::Parse("1-ff00:0:1#1");
    ASSERT_TRUE(hp.has_value());
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 1, 2));
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 2, 1));
    EXPECT_FALSE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 2, 2));

    hp = HopPredicate::Parse("1-ff00:0:1#1,2");
    ASSERT_TRUE(hp.has_value());
    EXPECT_TRUE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 1, 2));
    EXPECT_FALSE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 1, 3));
    EXPECT_FALSE(hp->match(IsdAsn(Isd(1), Asn(0xff00'0000'0001ull)), 3, 2));
}

TEST(PathPolicy, HopPredicateSequence)
{
    namespace pm = scion::path_meta;
    using namespace scion;
    using namespace scion::path_policy;
    using namespace scion::path_policy::details;

    static const pm::Interfaces meta(std::vector<pm::Hop>{
        pm::Hop{
            .isdAsn = IsdAsn(0x1ff0000000111),
            .ingress = 0,
            .egress = 2,
        },
        pm::Hop{
            .isdAsn = IsdAsn(0x2ff0000000211),
            .ingress = 5,
            .egress = 4,
        },
        pm::Hop{
            .isdAsn = IsdAsn(0x2ff0000000222),
            .ingress = 3,
            .egress = 0,
        },
    });

    auto seq = interfacesToSeqExpr(meta);
    ASSERT_EQ(seq, "1-ff00:0:111#0,2 2-ff00:0:211#5,4 2-ff00:0:222#3,0");

    auto re = translateHopSeqExprToRegex("0*");
    ASSERT_TRUE(re.has_value());
    EXPECT_TRUE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("1 0+ 2");
    ASSERT_TRUE(re.has_value());
    EXPECT_TRUE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("1 0* 1");
    ASSERT_TRUE(re.has_value());
    EXPECT_FALSE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("0* 2-ff00:0:211 0*");
    ASSERT_TRUE(re.has_value());
    EXPECT_TRUE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("0* 2-ff00:0:211#5,4 0*");
    ASSERT_TRUE(re.has_value());
    EXPECT_TRUE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("0* 2-ff00:0:211#5,6 0*");
    ASSERT_TRUE(re.has_value());
    EXPECT_FALSE(std::regex_match(seq, *re));

    // extra spaces around hop predicates
    re = translateHopSeqExprToRegex(" 1-ff00:0:111#2  0*  2-ff00:0:222#3 ");
    ASSERT_TRUE(re.has_value());
    EXPECT_TRUE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("1-ff00:0:111#2 0 (2-ff00:0:222#1 | 2-ff00:0:222#3)");
    ASSERT_TRUE(re.has_value());
    EXPECT_TRUE(std::regex_match(seq, *re));

    re = translateHopSeqExprToRegex("1-ff00:0:111#2 0+ 2-ff00:0:222#1");
    ASSERT_TRUE(re.has_value());
    EXPECT_FALSE(std::regex_match(seq, *re));
}

TEST(PathPolicy, PolicySet)
{
    namespace pm = scion::path_meta;
    using namespace scion;
    using namespace scion::path_policy;
    using namespace std::chrono_literals;

    PolicySet policies;
    auto [ec, msg] = policies.loadJsonFile(TEST_BASE_PATH / "path/data/policy.json");
    ASSERT_FALSE(ec) << msg;

    auto src = unwrap(IsdAsn::Parse("1-64512"));
    auto dst = unwrap(IsdAsn::Parse("1-ff00:0:1"));
    std::vector<PathPtr> paths;
    for (auto&& buf : loadPackets("path/data/paths.bin")) {
        proto::daemon::v1::Path pb;
        ASSERT_TRUE(pb.ParseFromArray(buf.data(), (int)(buf.size())));
        auto flags = daemon::PathReqFlags::AllMetadata;
        auto res = daemon::details::pathFromProtobuf(src, dst, pb, flags);
        ASSERT_TRUE(res.has_value()) << getError(res);
        paths.push_back(std::move(*res));
    }

    auto& policy = policies.getPolicy(
        unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:34000")),
        unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:22")),
        hdr::ScionProto::TCP,
        0
    );
    EXPECT_FALSE(policy.test(*paths.at(0)));
    EXPECT_FALSE(policy.test(*paths.at(1)));
    EXPECT_TRUE(policy.test(*paths.at(2)));

    // Apply policy
    std::vector copy = paths;
    auto filtered = policies.apply(
        unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:34000")),
        unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:22")),
        hdr::ScionProto::UDP,
        1,
        copy
    );
    ASSERT_EQ(filtered.data(), copy.data());
    EXPECT_THAT(filtered, testing::ElementsAre(
        paths.at(2), paths.at(1)
    ));

    // Expect failover
    copy = paths;
    filtered = policies.apply(
        unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:32000")),
        unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:80")),
        hdr::ScionProto::TCP,
        1,
        copy
    );
    ASSERT_EQ(filtered.data(), copy.data());
    EXPECT_THAT(filtered, testing::ElementsAre(
        paths.at(2)
    ));

    // Match SCMP and short-circuit to default
    copy = paths;
    filtered = policies.apply(
        unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:0")),
        unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:0")),
        hdr::ScionProto::SCMP,
        0,
        copy
    );
    ASSERT_EQ(filtered.data(), copy.data());
    EXPECT_THAT(filtered, testing::ElementsAre(
        paths.at(1), paths.at(2), paths.at(0)
    ));
}

TEST(PathPolicy, MatcherSelectsDefaultPolicy)
{
    using namespace scion;
    using namespace scion::path_policy;

    auto src = unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:34000"));
    auto dst = unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:22"));
    auto policy = R"({
        "matchers": [
            {
                "traffic_class": 1,
                "policy": "default",
            },
            {
                "protocol": "udp",
                "policy": "p1",
            }
        ],
        "policies": {
            "p1": { "requirements": {"min_mtu": 1280} },
        }
    })";

    PolicySet policies;
    auto [ec, msg] = policies.loadJsonString(policy);
    ASSERT_FALSE(ec) << msg;

    // fallthrough to default, because no matcher matches
    auto& def = policies.getPolicy(src, dst, hdr::ScionProto::TCP, 0);
    // second matcher matches
    auto& p1 = policies.getPolicy(src, dst, hdr::ScionProto::UDP, 0);
    EXPECT_NE(&def, &p1);
    // both match, short-circuit to default
    EXPECT_EQ(&policies.getPolicy(src, dst, hdr::ScionProto::UDP, 1), &def);
}

TEST(PathPolicy, EmptyPolicySet)
{
    namespace pm = scion::path_meta;
    using namespace scion;
    using namespace scion::path_policy;
    using namespace std::chrono_literals;

    PolicySet policies;

    auto src = unwrap(IsdAsn::Parse("1-64512"));
    auto dst = unwrap(IsdAsn::Parse("1-ff00:0:1"));
    std::vector<PathPtr> paths;
    for (auto&& buf : loadPackets("path/data/paths.bin")) {
        proto::daemon::v1::Path pb;
        ASSERT_TRUE(pb.ParseFromArray(buf.data(), (int)(buf.size())));
        auto flags = daemon::PathReqFlags::AllMetadata;
        auto res = daemon::details::pathFromProtobuf(src, dst, pb, flags);
        ASSERT_TRUE(res.has_value()) << getError(res);
        paths.push_back(std::move(*res));
    }

    // All paths with metadata are accepted
    std::vector copy = paths;
    auto filtered = policies.apply(
        unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:34000")),
        unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:22")),
        hdr::ScionProto::UDP,
        1,
        copy
    );
    ASSERT_EQ(filtered.data(), copy.data());
    EXPECT_THAT(filtered, testing::ElementsAreArray(paths));

    // Path without metadata are rejected
    copy = paths;
    copy[1]->removeAttribute(PATH_ATTRIBUTE_INTERFACES);
    copy[1]->removeAttribute(PATH_ATTRIBUTE_HOP_META);
    copy[1]->removeAttribute(PATH_ATTRIBUTE_LINK_META);
    filtered = policies.apply(
        unwrap(ScIPEndpoint::Parse("1-64512,127.0.0.1:34000")),
        unwrap(ScIPEndpoint::Parse("[1-ff00:0:1,10.0.0.1]:22")),
        hdr::ScionProto::UDP,
        1,
        copy
    );
    ASSERT_EQ(filtered.data(), copy.data());
    EXPECT_THAT(filtered, testing::ElementsAre(
        paths.at(0), paths.at(2)
    ));

    // The empty path is always accepted
    paths = {makeEmptyPath(src)};
    copy = paths;
    filtered = policies.apply(
        unwrap(ScIPEndpoint::Parse("1-64512,10.0.0.1:34000")),
        unwrap(ScIPEndpoint::Parse("1-64512,10.0.0.2:34000")),
        hdr::ScionProto::UDP,
        1,
        copy
    );
    ASSERT_EQ(filtered.data(), copy.data());
    EXPECT_THAT(filtered, testing::ElementsAreArray(paths));
}

TEST(PathPolicy, LoadErrorNoMatchers)
{
    using namespace scion::path_policy;
    auto policy = R"({"policies": {}})";
    PolicySet policies;
    auto [ec, msg] = policies.loadJsonString(policy);
    ASSERT_TRUE(ec) << "policies are mandatory even if empty";
}

TEST(PathPolicy, LoadErrorNoPolicies)
{
    using namespace scion::path_policy;
    auto policy = R"({"matchers": []})";
    PolicySet policies;
    auto [ec, msg] = policies.loadJsonString(policy);
    ASSERT_TRUE(ec) << "matchers are mandatory even if empty";
}
