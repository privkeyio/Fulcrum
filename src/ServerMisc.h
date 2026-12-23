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
#pragma once

#include "Version.h"

#include <QString>

#include <optional>

namespace ServerMisc
{
    inline constexpr auto HashFunction = "sha256";

    /// Used in various places to rejects old clients or incompatible peers.
    inline constexpr Version MinProtocolVersion{1, 4, 0}, MaxProtocolVersion{1, 6, 0};
    /// The first version where we expect clients to be "token aware" and thus we return token_data to them by default
    /// in e.g. listunspent and get_balance.
    inline constexpr Version MinTokenAwareProtocolVersion{1, 5, 0};

    /// Electrum protocol 1.8, from the draft "Electrum protocol: variable-length block headers": the client reads each
    /// header's length from bit 31 of its version field (80 or 164 bytes) and knows a v2 header's block is identified
    /// by its BLAKE2b hash. Offered to clients on every chain, beside 1.4 to MaxProtocolVersion; there is no 1.7, whose
    /// changes are not implemented. MaxProtocolVersion is left at 1.6 because PeerMgr judges other servers by it, and
    /// this server neither peers nor announces itself as a 1.8 server.
    inline constexpr Version ProtocolVersionHeaderLengths{1, 8, 0};

    /// The protocol version to agree with a client that sent `server.version` with `clientMax` alone (`clientMin`
    /// empty) or the range [`clientMin`, `clientMax`]. Returns an invalid Version to refuse.
    ///
    /// Supported: MinProtocolVersion to MaxProtocolVersion, and ProtocolVersionHeaderLengths. A single version is
    /// accepted if it is one of those. A range gets the highest supported version within it: 1.8 if it reaches 1.8,
    /// else the lower of its top and 1.6; refused if that is below the range's bottom (or below 1.4).
    ///
    /// `offerHeaderLengths` false (the default of the `electrum_1_8` option) leaves 1.8 out: only 1.4 to 1.6 are
    /// offered, as before this change.
    Version NegotiateProtocol(std::optional<Version> clientMin, const Version &clientMax, bool offerHeaderLengths = true);

    /// Whether `blockchain.block.headers` answers with a list of hex headers rather than one concatenated hex string:
    /// a list from 1.6 (as Fulcrum has since 1.6), and the concatenated string again at 1.8. A 1.8 client reads
    /// either; Electrs Pruned, which speaks 1.8 on the BLAKE2b chain, sends the string, so a tool written against it
    /// gets the same reply here.
    constexpr bool HeadersAsList(const Version &protocolVersion) noexcept {
        return protocolVersion >= Version{1, 6, 0} && protocolVersion < ProtocolVersionHeaderLengths;
    }

    extern const QString AppVersion,  ///< in string form suitable for sending in protocol or banner e.g. "2.0"
                         AppSubVersion; ///< e.g. "Fulcrum 2.0"

    /// The amount of time we wait before initiating auto-kick when the globalSubsLimitReached signal has been asserted by a Server instance.
    inline constexpr double kMaxSubsAutoKickDelaySecs = 0.25;
    /// The rate limit for suppression of dupe global "max subs" warnings to log.
    inline constexpr double kMaxSubsWarningsRateLimitSecs = 0.251;
    /// The rate limit for suppression of dupe per-IP "max subs" warnings to log.
    inline constexpr double kMaxSubsPerIPWarningsRateLimitSecs = 1.0;
    /// The rate limit for suppression of dupe per-IP "connection limit exceeded" warnings to log.
    inline constexpr double kMaxClientsPerIPWarningRateLimitSecs = 5.0;
    /// This key is used in the stats() map for each Server instance to save bloom filter info
    inline constexpr auto kBloomFiltersKey = "bloom filters";
}

