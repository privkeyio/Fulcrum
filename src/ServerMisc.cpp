#include "Common.h"
#include "ServerMisc.h"

#include <algorithm>

namespace ServerMisc
{
    const QString AppVersion(VERSION);
    // This server follows Bitcoin's change of proof-of-work algorithm to BLAKE2b, so past the activation height it serves a chain
    // the stock build does not. Say so where clients, crawlers and the peer network can see it: a wallet that
    // cannot tell the two apart has no way to know which rules the data it is given came from. Kept out of
    // VERSION so that macro stays equal to upstream's and release merges do not conflict on it.
    const QString AppSubVersion = QString("%1 %2+blake2b").arg(APPNAME, VERSION);

    Version NegotiateProtocol(std::optional<Version> clientMin, const Version &clientMax, bool offerHeaderLengths)
    {
        const auto supported = [offerHeaderLengths](const Version &v) {
            return (v >= MinProtocolVersion && v <= MaxProtocolVersion) || (offerHeaderLengths && v == ProtocolVersionHeaderLengths);
        };
        if (!clientMax.isValid())
            return Version();
        if (!clientMin)
            return supported(clientMax) ? clientMax : Version();
        if (!clientMin->isValid() || *clientMin > clientMax)
            return Version();
        const Version pick = offerHeaderLengths && clientMax >= ProtocolVersionHeaderLengths ? ProtocolVersionHeaderLengths
                                                                       : std::min(clientMax, MaxProtocolVersion);
        if (pick < std::max(*clientMin, MinProtocolVersion))
            return Version();
        return pick;
    }
}
