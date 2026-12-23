//
// Fulcrum - A fast & nimble SPV Server for Bitcoin Cash
// Copyright (C) 2019-2026 Calin A. Culianu <calin.culianu@gmail.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program (see LICENSE.txt).  If not, see
// <https://www.gnu.org/licenses/>.
//
#include "ServerMisc.h"
#include "Tests.h"
#include "Version.h"

#include <QString>

#include <optional>

namespace {

/// The negotiated version as a string, "refused" for an invalid one. `min` empty means a single version was sent.
QString negotiate(const char *min, const char *max, bool offer18 = true) {
    const std::optional<Version> clientMin = min ? std::optional<Version>(Version(QString(min))) : std::nullopt;
    const Version v = ServerMisc::NegotiateProtocol(clientMin, Version(QString(max)), offer18);
    return v.isValid() ? v.toString() : QStringLiteral("refused");
}

} // namespace

TEST_SUITE(protocol)

TEST_CASE(single_version) {
    // 1.4 to 1.6 as before, and exactly 1.8; no 1.7, nothing above 1.8
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.3"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.4"), QString("1.4"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.4.2"), QString("1.4.2"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.5"), QString("1.5"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.6"), QString("1.6"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.7"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.8"), QString("1.8"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.8.0"), QString("1.8"));     // answered as "1.8"
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.8.1"), QString("refused")); // exactly 1.8
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.5.9"), QString("1.5.9"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.6.1"), QString("refused")); // above 1.6.0, as before
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.9"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "garbage"), QString("refused"));
};

TEST_CASE(version_range) {
    // the highest supported version within the range
    TEST_CHECK_EQUAL(negotiate("1.3", "1.4.2"), QString("1.4.2"));
    TEST_CHECK_EQUAL(negotiate("1.4", "1.6"), QString("1.6"));   // unchanged from before 1.8
    TEST_CHECK_EQUAL(negotiate("1.4", "1.7"), QString("1.6"));   // 1.7 is not offered
    TEST_CHECK_EQUAL(negotiate("1.3", "1.8"), QString("1.8"));
    TEST_CHECK_EQUAL(negotiate("1.7", "1.8"), QString("1.8"));
    TEST_CHECK_EQUAL(negotiate("1.4", "2.0"), QString("1.8"));
    TEST_CHECK_EQUAL(negotiate("1.7", "1.7"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate("1.9", "2.0"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate("1.0", "1.3"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate("1.8", "1.4"), QString("refused")); // reversed
    TEST_CHECK_EQUAL(negotiate("1.4", "1.8.1"), QString("1.8"));   // a range reaching 1.8 gets 1.8
    TEST_CHECK_EQUAL(negotiate("1.4", "1.6.1"), QString("1.6"));
    TEST_CHECK_EQUAL(negotiate("1.8", "1.8"), QString("1.8"));
    TEST_CHECK_EQUAL(negotiate("1.8.1", "2.0"), QString("refused"));
    TEST_CHECK_EQUAL(negotiate("1.6.1", "1.7"), QString("refused"));
};

TEST_CASE(electrum_1_8_off) {
    // electrum_1_8 = false (the default): exactly the 1.4 to 1.6 negotiation from before 1.8 was added
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.6", false), QString("1.6"));
    TEST_CHECK_EQUAL(negotiate(nullptr, "1.8", false), QString("refused"));
    TEST_CHECK_EQUAL(negotiate("1.4", "1.6", false), QString("1.6"));
    TEST_CHECK_EQUAL(negotiate("1.4", "2.0", false), QString("1.6"));
    TEST_CHECK_EQUAL(negotiate("1.3", "1.8", false), QString("1.6"));
    TEST_CHECK_EQUAL(negotiate("1.8", "1.8", false), QString("refused"));
    TEST_CHECK_EQUAL(negotiate("1.7", "2.0", false), QString("refused"));
};

TEST_CASE(headers_reply_form) {
    // blockchain.block.headers: a concatenated hex string below 1.6 and at 1.8, a list from 1.6 to below 1.8
    TEST_CHECK(!ServerMisc::HeadersAsList(Version{1, 4, 0}));
    TEST_CHECK(!ServerMisc::HeadersAsList(Version{1, 4, 2}));
    TEST_CHECK(!ServerMisc::HeadersAsList(Version{1, 5, 0}));
    TEST_CHECK(ServerMisc::HeadersAsList(Version{1, 6, 0}));
    TEST_CHECK(!ServerMisc::HeadersAsList(Version{1, 8, 0}));
};

TEST_SUITE_END()
