/* -*- mode: c++; indent-tabs-mode: nil -*- */
/** @file QoreZSock.cpp defines the QoreZSock C++ class */
/*
    Qore Programming Language

    Copyright (C) 2017 - 2026 Qore Technologies, s.r.o.

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
*/

#include "zmq-module.h"

#include "QC_ZSocket.h"

#include <memory>
#include <string>
#include <vector>

#include <stdlib.h>
#include <strings.h>
#include <ctype.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>

// Helper function to parse port string safely
// Returns port number, or 0 for wildcard/dynamic port ("*" or "!", optionally followed by a port range)
static int parsePort(const char* port_str) {
    if (!port_str || !*port_str || *port_str == '*' || *port_str == '!') {
        return 0;  // Dynamic port
    }
    return atoi(port_str);
}

// Validates a port exactly, so that the port the sandbox checks is the port libzmq uses, and gives its canonical
// form.  A port must be the digits of a number from 0 to 65535 (leading zeros allowed, normalised away); for a bind
// libzmq's dynamic-port form "*" is also accepted.  Anything else is refused (an exception is raised), so that the
// port the sandbox checks is the port libzmq uses.  No regular expression is used: the text is scanned by hand in a
// single bounded pass (no recursion), so a port text of any length is handled without exhausting the stack.
// Returns 0 for OK (canon set), -1 for error.
static int zmq_canon_port(const std::string& raw, bool is_bind, const char* transport, std::string& canon,
        ExceptionSink* xsink, bool quiet = false) {
    if (!raw.empty() && raw.find_first_not_of("0123456789") == std::string::npos) {
        errno = 0;
        char* end = nullptr;
        long v = strtol(raw.c_str(), &end, 10);
        if (!errno && end && !*end && v >= 0 && v <= 65535) {
            canon = std::to_string(static_cast<int>(v));
            return 0;
        }
        if (quiet) {
            xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint: the port is not in the range 0 - 65535",
                transport);
        } else {
            xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint: port \"%s\" is not in the range "
                "0 - 65535", transport, raw.c_str());
        }
        return -1;
    }
    if (is_bind && raw == "*") {
        canon = raw;
        return 0;
    }
    if (quiet) {
        xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint: the port is not a valid port%s; the port "
            "the sandbox checks must be the port libzmq uses", transport, is_bind ? " or \"*\"" : "");
    } else {
        xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint: port \"%s\" is not a valid port%s; the port "
            "the sandbox checks must be the port libzmq uses", transport, raw.c_str(),
            is_bind ? " or \"*\"" : "");
    }
    return -1;
}

namespace {
//! frees the results of getaddrinfo()
struct ZmqAddrInfoFree {
    void operator()(struct addrinfo* ai) const {
        if (ai) {
            freeaddrinfo(ai);
        }
    }
};
typedef std::unique_ptr<struct addrinfo, ZmqAddrInfoFree> zmq_addrinfo_ptr;

//! sets the port of an IPv4 or IPv6 address
void zmq_set_port(struct sockaddr* addr, int port) {
    if (addr->sa_family == AF_INET) {
        reinterpret_cast<struct sockaddr_in*>(addr)->sin_port = htons(port);
    } else if (addr->sa_family == AF_INET6) {
        reinterpret_cast<struct sockaddr_in6*>(addr)->sin6_port = htons(port);
    }
}

//! returns the numeric form of an address for an endpoint: an IPv6 address in brackets, with its scope as a number
int zmq_format_address(const struct sockaddr* addr, std::string& out, ExceptionSink* xsink) {
    char buf[INET6_ADDRSTRLEN];
    if (addr->sa_family == AF_INET) {
        if (inet_ntop(AF_INET, &reinterpret_cast<const struct sockaddr_in*>(addr)->sin_addr, buf, sizeof buf)) {
            out = buf;
            return 0;
        }
    } else if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6* addr6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        if (inet_ntop(AF_INET6, &addr6->sin6_addr, buf, sizeof buf)) {
            out = "[";
            out += buf;
            if (addr6->sin6_scope_id) {
                out += "%" + std::to_string(addr6->sin6_scope_id);
            }
            out += "]";
            return 0;
        }
    }
    xsink->raiseException("ZMQ-ENDPOINT-ERROR", "cannot format an address of family %d for an endpoint",
        static_cast<int>(addr->sa_family));
    return -1;
}

//! splits "<host>:<port>", where the host can be an IPv6 address in brackets
/** @param s the string to split
    @param need_port if false, the port is optional
    @param transport the name of the transport for errors
    @param host the host as given (an IPv6 address keeps its brackets)
    @param port the port as given; empty if there is none

    @return 0 for OK, -1 for error (exception raised)
*/
int zmq_split_host_port(const std::string& s, bool need_port, bool is_bind, const char* transport, std::string& host,
        std::string& port, ExceptionSink* xsink, bool quiet = false) {
    port.clear();
    std::string raw_port;
    if (!s.empty() && s[0] == '[') {
        // a bracketed IPv6 address: a single "[...]", then nothing or ":<port>"; any trailing byte after "]" that is
        // not a port separator is refused, so that the address the sandbox checks is the address libzmq uses
        size_t close = s.find(']');
        if (close == std::string::npos || (close + 1 < s.size() && s[close + 1] != ':')) {
            xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: invalid IPv6 address",
                transport);
            return -1;
        }
        host = s.substr(0, close + 1);
        if (close + 1 < s.size()) {
            raw_port = s.substr(close + 2);
        }
    } else {
        // split at the last colon, exactly as libzmq does (strrchr(':')), for both a destination and a source, so the
        // address the sandbox checks is the address libzmq uses; a form that is not a valid numeric address is caught
        // later by host()
        size_t colon = s.rfind(':');
        if (colon == std::string::npos) {
            host = s;
        } else {
            host = s.substr(0, colon);
            raw_port = s.substr(colon + 1);
        }
    }
    if (need_port && raw_port.empty()) {
        xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: missing port", transport);
        return -1;
    }
    if (host.empty()) {
        xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: missing host", transport);
        return -1;
    }
    // validate the port exactly and give its canonical form, so the endpoint is rebuilt from the parsed port and not
    // from the raw text, keeping the port the sandbox checks the port libzmq uses
    if (!raw_port.empty() && zmq_canon_port(raw_port, is_bind, transport, port, xsink, quiet)) {
        return -1;
    }
    return 0;
}

//! Checks the hosts of endpoints against a sandbox and gives the numeric address that a connection or bind uses
/** For a connection destination, every address of a host name must be allowed; the endpoint then names the first of
    them that the socket can use, so that libzmq connects to the address that was checked, also when it reconnects.
    A local address (a bind or a source) must be a numeric address or \c "*" where binding is restricted, as libzmq
    takes a name as an interface name before it resolves it as a host name.
*/
class ZmqEndpointPolicy {
public:
    //! creates the object
    /** @param sm the sandbox manager that governs the code
        @param ipv6 true if the socket can use IPv6 addresses (\c ZMQ_IPV6)
    */
    DLLLOCAL ZmqEndpointPolicy(QoreSandboxManager* sm, bool ipv6) : sm(sm), ipv6(ipv6) {
    }

    //! checks a host and gives the address to use in the endpoint
    /** @param host the host as given in the endpoint: a numeric address (an IPv6 address in brackets or not, with an
        optional scope), \c "*" for all interfaces (local addresses only) or a host name (destinations only, where
        binding is restricted)
        @param port_str the port as given; empty if none
        @param proto \c QSEC_NET_TCP or \c QSEC_NET_UDP
        @param local true for a local address (a bind or the source of a connection), false for a destination
        @param transport the name of the transport for errors
        @param out the host to use in the endpoint: \a host itself if it is numeric or \c "*", otherwise the numeric
        form of the first of its addresses that the socket can use

        @return 0 for OK, -1 for error (exception raised)
    */
    DLLLOCAL int host(const std::string& host, const std::string& port_str, int proto, bool local,
            const char* transport, std::string& out, ExceptionSink* xsink, bool quiet = false) {
        int port = parsePort(port_str.c_str());
        std::string name = host;
        if (name.size() >= 2 && name.front() == '[' && name.back() == ']') {
            name = name.substr(1, name.size() - 2);
        }

        // "*" means all local interfaces: only a local address (a bind or a source), never a destination
        if (name == "*") {
            if (!local) {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "\"*\" cannot be a %s connection destination; it names "
                    "all local interfaces and can only be used for a bind or a source address", transport);
                return -1;
            }
            // libzmq binds in6addr_any ("::") when ZMQ_IPV6 is set, INADDR_ANY ("0.0.0.0") otherwise, and a "::" bind
            // with ZMQ_IPV6 is dual-stack and also accepts IPv4, so both families' ANY address must be allowed.  The
            // literal address that was checked is given to libzmq (never "*"), so the address bound is the address
            // checked.
            if (ipv6) {
                if (!checkAny(AF_INET6, port, proto, xsink) || !checkAny(AF_INET, port, proto, xsink)) {
                    return -1;
                }
                out = "[::]";
            } else {
                if (!checkAny(AF_INET, port, proto, xsink)) {
                    return -1;
                }
                out = "0.0.0.0";
            }
            return 0;
        }

        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = proto == QSEC_NET_TCP ? SOCK_STREAM : SOCK_DGRAM;

        // a numeric address: check it and give libzmq its normalised form, so the address checked is the address used
        {
            hints.ai_flags = AI_NUMERICHOST;
            struct addrinfo* res = nullptr;
            if (!getaddrinfo(name.c_str(), nullptr, &hints, &res)) {
                zmq_addrinfo_ptr holder(res);
                const struct sockaddr* use = nullptr;
                for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
                    // a numeric IPv6 address can only be used with ZMQ_IPV6 (otherwise libzmq cannot use it); give a
                    // clear error rather than a silent failure in the I/O thread
                    if (ai->ai_family == AF_INET6 && !ipv6) {
                        if (quiet) {
                            xsink->raiseException("ZMQ-ENDPOINT-ERROR", "a numeric IPv6 %s address can only be used "
                                "with the ZMQ_IPV6 option", transport);
                        } else {
                            xsink->raiseException("ZMQ-ENDPOINT-ERROR", "the numeric IPv6 address \"%s\" can only be "
                                "used with the ZMQ_IPV6 option", name.c_str());
                        }
                        return -1;
                    }
                    zmq_set_port(ai->ai_addr, port);
                    // a UDP bind to a multicast group: libzmq binds the wildcard address and joins the group, so the
                    // address that would be bound is not the group and cannot be checked; refuse under a policy
                    if (local && proto == QSEC_NET_UDP && isMulticast(ai->ai_addr)) {
                        xsink->raiseException("NETWORK-ACCESS-DENIED", "a multicast group cannot be bound with udp:// "
                            "where the network is restricted, as libzmq binds the wildcard address and joins the "
                            "group, so the address that would be bound cannot be checked");
                        return -1;
                    }
                    if (!check(name.c_str(), ai->ai_addr, ai->ai_addrlen, proto, local, xsink)) {
                        return -1;
                    }
                    // a local unspecified IPv6 address ("::", however it is written: "[::]", ":::port", "[0:0::0]", or
                    // a source "[::]:0;...") binds the same dual-stack socket as "*", so libzmq also accepts IPv4 and
                    // the IPv4 wildcard (0.0.0.0) must be allowed too (ruling 12); checked on the address, not the text
                    if (local && ai->ai_family == AF_INET6
                        && IN6_IS_ADDR_UNSPECIFIED(
                            &reinterpret_cast<const struct sockaddr_in6*>(ai->ai_addr)->sin6_addr)
                        && !checkAny(AF_INET, port, proto, xsink)) {
                        return -1;
                    }
                    if (!use) {
                        use = ai->ai_addr;
                    }
                }
                if (!use) {
                    out = host;
                    return 0;
                }
                return zmq_format_address(use, out, xsink);
            }
        }

        // a name that is not numeric
        if (local) {
            // a local address (a bind or a source): libzmq takes the text as an interface name before it resolves it
            // as a host name, and the check can neither tell one from the other nor know which address libzmq would
            // use, so where binding is restricted only a numeric address or "*" is accepted (refuse; do not guess)
            if (sm->networkRestricts()) {
                xsink->raiseException("NETWORK-ACCESS-DENIED", "the name \"%s\" cannot be used as a local %s address "
                    "where binding is restricted: libzmq takes it as an interface name before a host name, so the "
                    "checked address and the bound address could differ; use a numeric address or \"*\"",
                    name.c_str(), transport);
                return -1;
            }
            // binding is not restricted: the name is used as given
            out = host;
            return 0;
        }

        // a host name as a connection destination: refuse it before any lookup if the policy can never allow it (the
        // name matches no allowed host pattern and no allowed range or default policy could allow its addresses), so a
        // denied name gives NETWORK-ACCESS-DENIED with no DNS query
        if (!sm->network().checkHostname(name.c_str(), port, proto)) {
            if (quiet) {
                xsink->raiseException("NETWORK-ACCESS-DENIED", "the %s is not allowed by the network policy",
                    transport);
            } else {
                xsink->raiseException("NETWORK-ACCESS-DENIED", "a %s connection to \"%s\" is not allowed by the "
                    "network policy", transport, name.c_str());
            }
            return -1;
        }
        // every address must be allowed, and the endpoint names the first address that the socket can use, so that
        // libzmq connects to a checked address (also when it reconnects)
        hints.ai_flags = 0;
        struct addrinfo* res = nullptr;
        int rc = getaddrinfo(name.c_str(), nullptr, &hints, &res);
        if (rc) {
            if (quiet) {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "failed to resolve the %s host: %s", transport,
                    gai_strerror(rc));
            } else {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "failed to resolve host '%s': %s", name.c_str(),
                    gai_strerror(rc));
            }
            return -1;
        }
        zmq_addrinfo_ptr holder(res);
        const struct sockaddr* use = nullptr;
        for (struct addrinfo* ai = res; ai; ai = ai->ai_next) {
            if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) {
                continue;
            }
            zmq_set_port(ai->ai_addr, port);
            if (!check(name.c_str(), ai->ai_addr, ai->ai_addrlen, proto, local, xsink)) {
                return -1;
            }
            if (!use && usable(ai->ai_family)) {
                use = ai->ai_addr;
            }
        }
        return useAddress(name, use, out, xsink, quiet);
    }

private:
    QoreSandboxManager* sm;
    bool ipv6;

    //! true if the socket can use an address of the family
    DLLLOCAL bool usable(int family) const {
        return family == AF_INET || (ipv6 && family == AF_INET6);
    }

    //! gives the numeric form of the address to use
    DLLLOCAL int useAddress(const std::string& name, const struct sockaddr* use, std::string& out,
            ExceptionSink* xsink, bool quiet = false) const {
        if (!use) {
            if (quiet) {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "the host has no address that the socket can use%s",
                    ipv6 ? "" : " (an IPv6 address needs the ZMQ_IPV6 option)");
            } else {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "'%s' has no address that the socket can use%s",
                    name.c_str(), ipv6 ? "" : " (an IPv6 address needs the ZMQ_IPV6 option)");
            }
            return -1;
        }
        return zmq_format_address(use, out, xsink);
    }

    //! checks an address; returns true if allowed, false if denied (exception raised)
    DLLLOCAL bool check(const char* name, const struct sockaddr* addr, socklen_t len, int proto, bool local,
            ExceptionSink* xsink) const {
        if (local) {
            return sm->checkNetworkBind(addr, len, proto, xsink);
        }
        return sm->checkNetworkAccess(name, addr, len, proto, xsink);
    }

    //! checks the ANY ("wildcard") address of a family for a bind; returns true if allowed, false if denied
    DLLLOCAL bool checkAny(int family, int port, int proto, ExceptionSink* xsink) const {
        if (family == AF_INET6) {
            struct sockaddr_in6 a6;
            memset(&a6, 0, sizeof a6);
            a6.sin6_family = AF_INET6;
            a6.sin6_addr = in6addr_any;
            a6.sin6_port = htons(port);
            return check(nullptr, reinterpret_cast<struct sockaddr*>(&a6), sizeof a6, proto, true, xsink);
        }
        struct sockaddr_in a4;
        memset(&a4, 0, sizeof a4);
        a4.sin_family = AF_INET;
        a4.sin_addr.s_addr = INADDR_ANY;
        a4.sin_port = htons(port);
        return check(nullptr, reinterpret_cast<struct sockaddr*>(&a4), sizeof a4, proto, true, xsink);
    }

    //! true for an IPv4 (224.0.0.0/4), IPv6 (ff00::/8) or IPv4-mapped IPv6 multicast address
    DLLLOCAL static bool isMulticast(const struct sockaddr* addr) {
        if (addr->sa_family == AF_INET) {
            uint32_t a = ntohl(reinterpret_cast<const struct sockaddr_in*>(addr)->sin_addr.s_addr);
            return (a & 0xf0000000u) == 0xe0000000u;
        }
        if (addr->sa_family == AF_INET6) {
            const struct in6_addr& a6 = reinterpret_cast<const struct sockaddr_in6*>(addr)->sin6_addr;
            if (a6.s6_addr[0] == 0xff) {
                return true;
            }
            if (IN6_IS_ADDR_V4MAPPED(&a6)) {
                return (a6.s6_addr[12] & 0xf0) == 0xe0;
            }
        }
        return false;
    }
};

//! the transports that take an address with a host
enum ZmqHostTransport {
    ZHT_TCP,    //!< tcp://[<source>;]<host>:<port>
    ZHT_UDP,    //!< udp://[<interface>;]<host>:<port>
};

//! checks an endpoint with a host and gives the endpoint with the addresses to use
/** @param policy the policy to check the hosts with
    @param prefix the transport prefix as given (ex: \c "tcp://")
    @param rest the address after the prefix
    @param kind the transport
    @param is_bind true for a bind
    @param transport the name of the transport for errors
    @param out the endpoint to use

    @return 0 for OK, -1 for error (exception raised)
*/
int zmq_check_host_endpoint(ZmqEndpointPolicy& policy, const std::string& prefix, const std::string& rest,
        ZmqHostTransport kind, bool is_bind, bool check_dest, const char* transport, std::string& out,
        ExceptionSink* xsink) {
    int proto = kind == ZHT_TCP ? QSEC_NET_TCP : QSEC_NET_UDP;
    std::string addr = rest;

    out = prefix;
    size_t semi = addr.find(';');
    if (semi != std::string::npos) {
        // the module splits at the first ";" and libzmq at the last, so more than one ";" is ambiguous and refused
        if (addr.find(';', semi + 1) != std::string::npos) {
            xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: more than one \";\" is not "
                "allowed", transport);
            return -1;
        }
        if (is_bind) {
            if (kind == ZHT_UDP) {
                // for udp:// a ";" names a multicast interface (a multicast bind), whose bound address cannot be
                // checked, so it is refused
                xsink->raiseException("NETWORK-ACCESS-DENIED", "a udp:// bind endpoint with an interface part cannot "
                    "be used where the network is restricted, as the address that would be bound cannot be checked");
            } else {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: a bind endpoint cannot have "
                    "a source address", transport);
            }
            return -1;
        }
        std::string src = addr.substr(0, semi);
        if (kind == ZHT_TCP) {
            // a TCP source is bound by libzmq, which uses the last ":" as the port separator: an unbracketed IPv6
            // address is ambiguous and must be bracketed, and a port is required
            if (src.empty() || (src[0] != '[' && src.find(':') != src.rfind(':'))) {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: a source IPv6 address must "
                    "be in brackets with a port (\"[address]:port\")", transport);
                return -1;
            }
            std::string sh, sp, so;
            if (zmq_split_host_port(src, true, true, transport, sh, sp, xsink)
                || policy.host(sh, sp, proto, true, transport, so, xsink)) {
                return -1;
            }
            out += so + ":" + sp + ";";
        } else {
            // a UDP interface part has no port
            std::string ih, ip, io;
            if (zmq_split_host_port(src, false, false, transport, ih, ip, xsink)) {
                return -1;
            }
            if (!ip.empty()) {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint format: a udp interface cannot have "
                    "a port", transport);
                return -1;
            }
            if (policy.host(ih, "", proto, true, transport, io, xsink)) {
                return -1;
            }
            // "*" names the default interface (index 0); libzmq wants the literal "*" or none here, not a numeric
            // wildcard address, so the interface part is omitted (the same meaning) rather than rewritten
            if (ih != "*") {
                out += io + ";";
            }
        }
        addr.erase(0, semi + 1);
    }

    // the destination: when the connection policy does not restrict (check_dest false), it is left exactly as given,
    // so that its name still follows DNS; otherwise it is checked and named by the address that was checked
    if (!check_dest) {
        out += addr;
        return 0;
    }
    std::string host, port, host_out;
    if (zmq_split_host_port(addr, true, is_bind, transport, host, port, xsink)
        || policy.host(host, port, proto, is_bind, transport, host_out, xsink)) {
        return -1;
    }
    out += host_out + ":" + port;
    return 0;
}
}

//! returns true if the endpoint starts with the transport prefix (ignoring case)
static bool zmq_has_prefix(const char* endpoint, const char* prefix, size_t len) {
    return !strncasecmp(endpoint, prefix, len);
}

int QoreZSock::checkEndpoint(const char* endpoint, bool is_bind, std::string& out, ExceptionSink* xsink) {
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    if (!smh) {
        // no sandbox: the endpoint is used as given
        out = endpoint;
        return 0;
    }
    QoreSandboxManager* sm = smh.get();

    // ZMQ endpoints: tcp://[source;]host:port, udp://[interface;]host:port, ipc:///path, inproc://name,
    //                pgm://interface;multicast:port, epgm://interface;multicast:port, ws://host:port[/path]
    // Note: udp:// is only supported by RADIO/DISH (draft) sockets; regular sockets reject it.
    struct {
        const char* prefix;
        ZmqHostTransport kind;
        const char* name;
    } static const host_transports[] = {
        {"tcp://", ZHT_TCP, "TCP"},
        {"udp://", ZHT_UDP, "UDP"},
    };
    for (const auto& t : host_transports) {
        size_t plen = strlen(t.prefix);
        if (zmq_has_prefix(endpoint, t.prefix, plen)) {
            // a connection with a source address, or a udp:// interface part, has a bind component and so is governed
            // by the bind policy too: gate it on networkRestricts() (a restricting connection or bind policy), not on
            // the connection policy alone.  A bind uses networkRestricts(); a plain connection the connection policy.
            bool has_source = strchr(endpoint + plen, ';') != nullptr;
            bool conn_restricts = sm->network().isRestricting();
            bool restricted = (is_bind || has_source) ? sm->networkRestricts() : conn_restricts;
            // without a restricting policy for the operation, nothing changes: the endpoint is used as given
            if (!restricted) {
                out = endpoint;
                return 0;
            }
            // an endpoint over 1023 bytes is refused: libzmq cannot report it back (ZMQ_LAST_ENDPOINT is capped), so
            // the checked endpoint could not be matched to the used one
            if (strlen(endpoint) > 1023) {
                xsink->raiseException("ZMQ-ENDPOINT-ERROR", "invalid %s endpoint: the endpoint is too long to be "
                    "valid", t.name);
                return -1;
            }
            // the address family that libzmq uses depends on ZMQ_IPV6 (read only here, for tcp and udp); if the
            // context has ended (ETERM) surface that as a bind/connect error with the errno, and if the option cannot
            // be read for another reason the family is unknown, so the endpoint is refused (uncertain -> refuse)
            int ipv6 = 0;
            size_t ilen = sizeof ipv6;
            if (getSocketOption(ZMQ_IPV6, &ipv6, &ilen)) {
                if (errno == ETERM) {
                    zmq_error(xsink, is_bind ? "ZSOCKET-BIND-ERROR" : "ZSOCKET-CONNECT-ERROR",
                        "cannot check the %s endpoint \"%s\"", t.name, endpoint);
                    return -1;
                }
                xsink->raiseException("NETWORK-ACCESS-DENIED", "cannot read the ZMQ_IPV6 option of the socket, so the "
                    "address family that libzmq would use for %s cannot be determined; the endpoint is refused where "
                    "the network is restricted", t.name);
                return -1;
            }
            ZmqEndpointPolicy policy(sm, ipv6 != 0);
            bool check_dest = is_bind ? true : conn_restricts;
            return zmq_check_host_endpoint(policy, std::string(endpoint, plen), endpoint + plen, t.kind, is_bind,
                check_dest, t.name, out, xsink);
        }
    }

    if (zmq_has_prefix(endpoint, "ws://", 5) || zmq_has_prefix(endpoint, "wss://", 6)) {
        // ws:// and wss:// carry the host in the request (and wss checks the TLS server name against it), so the
        // endpoint cannot be made to name only the checked address; refused where a
        // connection is restricted (binding alone does not count), and a bind where binding or a connection is
        if (is_bind ? sm->networkRestricts() : sm->network().isRestricting()) {
            xsink->raiseException("NETWORK-ACCESS-DENIED", "ws:// and wss:// endpoints cannot be used where the "
                "network is restricted, as the connection cannot be made to name only the address that was checked");
            return -1;
        }
        out = endpoint;
        return 0;
    }

    if (zmq_has_prefix(endpoint, "ipc://", 6)) {
        // a Unix domain socket: the path that libzmq would bind or connect cannot be checked so that only the checked
        // path is used, so ipc:// is refused where the network or the filesystem is restricted
        if (sm->networkRestricts() || sm->filesystemRestricts()) {
            xsink->raiseException("NETWORK-ACCESS-DENIED", "ipc:// endpoints cannot be used where the network or the "
                "filesystem is restricted, as the path that libzmq would use cannot be checked so that only the "
                "checked path is used");
            return -1;
        }
        out = endpoint;
        return 0;
    }

    if (zmq_has_prefix(endpoint, "inproc://", 9)) {
        // In-process transport - no network access needed
        out = endpoint;
        return 0;
    }

    if (zmq_has_prefix(endpoint, "pgm://", 6) || zmq_has_prefix(endpoint, "epgm://", 7)) {
        // pgm:// and epgm:// are multicast: the interface and the group that libzmq would use cannot be checked so
        // that only the checked address is used; refused where the network is restricted
        if (sm->networkRestricts()) {
            xsink->raiseException("NETWORK-ACCESS-DENIED", "pgm:// and epgm:// endpoints cannot be used where the "
                "network is restricted, as the address that libzmq would use cannot be checked");
            return -1;
        }
        out = endpoint;
        return 0;
    }

    // vmci://, tipc://, norm:// and any unknown transport: the destination cannot be checked, so they are refused
    // where the network is restricted (without a restricting policy nothing changes: the endpoint is used as given)
    if (!sm->networkRestricts()) {
        out = endpoint;
        return 0;
    }
    xsink->raiseException("NETWORK-ACCESS-DENIED", "the transport of this endpoint cannot be used where the network "
        "is restricted, as the address that libzmq would use cannot be checked");
    return -1;
}

int QoreZSock::checkSocksProxy(const char* value, size_t len, std::string& out, bool& changed,
        ExceptionSink* xsink) {
    changed = false;
    if (!len || !value) {
        // clearing the proxy: pass it through unchanged (the caller uses the original pointer and length)
        return 0;
    }
    out.assign(value, len);
    if (out.empty()) {
        return 0;
    }
    QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
    if (!smh) {
        return 0;
    }
    QoreSandboxManager* sm = smh.get();
    // without a restricting network or bind policy nothing changes: the proxy value is used as given (the proxy's
    // source part is a bind, so a restricting bind policy counts too)
    if (!sm->networkRestricts()) {
        return 0;
    }
    // libzmq parses the proxy value with the tcp parser and binds the part before a ";" as a source; that bind cannot
    // be checked here, so a ";" in the proxy value is refused.  A "@" (as in "user:password@host") is refused before
    // any lookup, so a credential never reaches the name lookup or an error text; no proxy value is shown in errors.
    if (out.find(';') != std::string::npos) {
        xsink->raiseException("NETWORK-ACCESS-DENIED", "a SOCKS proxy value cannot contain \";\" where the network is "
            "restricted, as libzmq would bind the part before it and that bind cannot be checked");
        return -1;
    }
    if (out.find('@') != std::string::npos) {
        xsink->raiseException("NETWORK-ACCESS-DENIED", "a SOCKS proxy value cannot contain \"@\" where the network is "
            "restricted; give the proxy as host:port only");
        return -1;
    }
    int ipv6 = 0;
    size_t ilen = sizeof ipv6;
    if (getSocketOption(ZMQ_IPV6, &ipv6, &ilen)) {
        if (errno == ETERM) {
            zmq_error(xsink, "ZSOCKET-OPTION-ERROR", "cannot check the SOCKS proxy");
            return -1;
        }
        xsink->raiseException("NETWORK-ACCESS-DENIED", "cannot read the ZMQ_IPV6 option of the socket, so the address "
            "family of the SOCKS proxy that libzmq would use cannot be determined; the proxy is refused where the "
            "network is restricted");
        return -1;
    }
    ZmqEndpointPolicy policy(sm, ipv6 != 0);
    // the proxy is a destination of the socket's connections; quiet=true keeps the proxy value out of error texts
    std::string host, port, host_out;
    if (zmq_split_host_port(out, true, false, "SOCKS proxy", host, port, xsink, true)
        || policy.host(host, port, QSEC_NET_TCP, false, "SOCKS proxy", host_out, xsink, true)) {
        return -1;
    }
    out = host_out + ":" + port;
    changed = true;
    return 0;
}

int QoreZSock::poll(short events, int timeout_ms, const char* meth, ExceptionSink *xsink) {
    // Check for interrupt before poll
    if (qore_check_cancel(xsink))
        return -1;

    zmq_pollitem_t p = { sock, 0, events, 0 };
    // the wait ends at once when the thread is cancelled or its Program is interrupted
    int rc = qore_zmq_poll(&p, 1, timeout_ms, meth, xsink);
    if (rc == QORE_ZMQ_POLL_CANCELLED) {
        return -1;
    }
    if (rc < 0) {
        zmq_error(xsink, "ZSOCKET-TIMEOUT", "error in zmq_poll() in %s()", meth);
        return -1;
    }
    if (!rc) {
        xsink->raiseException("ZSOCKET-TIMEOUT", "timeout waiting %d ms in %s() for data%s on the socket",
            timeout_ms, meth, events & ZMQ_POLLOUT ? " to be sent" : "");
        return -1;
    }
    return 0;
}

// like czmq's zsock_attach()
int QoreZSock::attach(ExceptionSink *xsink, const char* endpoints, bool do_bind) {
    if (!endpoints) {
        return 0;
    }
    // split the endpoint list on commas by hand (no regex), keeping the splitting rules of the former token iterator:
    // an empty part stays an empty endpoint (an error when used), and a single trailing comma is ignored
    std::vector<std::string> vec;
    {
        std::string s(endpoints);
        size_t start = 0;
        while (true) {
            size_t comma = s.find(',', start);
            if (comma == std::string::npos) {
                vec.emplace_back(s.substr(start));
                break;
            }
            vec.emplace_back(s.substr(start, comma - start));
            start = comma + 1;
        }
        if (vec.size() > 1 && vec.back().empty()) {
            vec.pop_back();
        }
    }

    // iterate all endpoints
    for (auto& str : vec) {
        if (str[0] == '@') {
            if (bind(xsink, &str.c_str()[1]) == -1) {
                return -1;
            }
        } else if (str[0] == '>') {
            if (connect(xsink, &str.c_str()[1])) {
                return -1;
            }
        } else if (do_bind) {
            if (bind(xsink, str.c_str()) == -1) {
                return -1;
            }
        } else if (connect(xsink, str.c_str())) {
            return -1;
        }
    }

    return 0;
}

int QoreZSock::bind(ExceptionSink *xsink, const char* endpoint, const char* err) {
    // Check for interrupt before bind
    if (qore_check_cancel(xsink)) {
        return -1;
    }

    // Check network access for sandbox; a bind uses the address that was checked
    std::string use;
    if (checkEndpoint(endpoint, true, use, xsink)) {
        return -1;
    }

    // the port the caller gave for a tcp:// bind (0/"*" means a dynamic port); bind() returns this when it is not
    // dynamic, so that it never returns another thread's port read back from ZMQ_LAST_ENDPOINT on a shared socket
    bool is_tcp = zmq_has_prefix(use.c_str(), "tcp://", 6);
    int given_port = 0;
    if (is_tcp) {
        size_t p = use.rfind(':');
        if (p != std::string::npos) {
            given_port = parsePort(use.c_str() + p + 1);
        }
    }

    // the endpoint as given can be unbound later; reserve a pending map entry before the library call so that a live
    // bind never lacks an entry (exception safe).  The entry is marked pending and carries a unique id: endEndpoint()
    // in another thread skips pending entries, so the entry cannot be erased from under this bind, and it is found
    // again by id below.  The value is provisionally what was passed; for tcp it is corrected to the endpoint libzmq
    // reports (its unbind key), while udp keeps the text used (libzmq's unbind key for udp, which has no scheme).
    bool mapped = use != endpoint;
    unsigned long id = mapped ? reserveEndpoint(bound_endpoints, endpoint, use) : 0;

    // NOTE: zmq_bind() is not affected by EINTR
    if (zmq_bind(sock, use.c_str())) {
        zmq_error(xsink, err, "failed to bind to \"%s\"", endpoint);
        if (mapped) {
            finishEndpoint(bound_endpoints, id, false, nullptr);
        }
        return -1;
    }

    // the endpoint that libzmq reports for the bind, with the port bound.  Committing the pending entry must happen
    // even if building this string throws (bad_alloc), so a live bind never keeps a pending entry (exception safe,
    // ruling 7); finishEndpoint() itself does not throw (it swaps the value in after clearing pending).
    char le[1024];
    size_t size = sizeof(le);
    std::string bound;
    try {
        if (!getSocketOption(ZMQ_LAST_ENDPOINT, &le, &size)) {
            bound = le;
        }
    } catch (...) {
        if (mapped) {
            finishEndpoint(bound_endpoints, id, true, nullptr);
        }
        throw;
    }
    // the port of a tcp:// bind: the given port when it is not dynamic, otherwise the port libzmq bound (read from the
    // reported endpoint after the last ':', no regex); read before the commit below, which takes the reported endpoint
    int port = 0;
    if (is_tcp) {
        port = given_port;
        if (!port) {
            const std::string& rep = bound.empty() ? use : bound;
            size_t p = rep.rfind(':');
            if (p != std::string::npos) {
                port = parsePort(rep.c_str() + p + 1);
            }
        }
    }

    if (mapped) {
        finishEndpoint(bound_endpoints, id, true, (is_tcp && !bound.empty()) ? &bound : nullptr);
    }
    return port;
}

int QoreZSock::connect(ExceptionSink *xsink, const char* endpoint, const char* err) {
    // Check for interrupt before connect
    if (qore_check_cancel(xsink)) {
        return -1;
    }

    // A SOCKS proxy makes the proxy, not this process, open the connection, to an address that the proxy resolves
    // (and libzmq binds a source part of the proxy value), so the checked address is not the one used; where the
    // network is restricted a connection through a proxy is refused, whoever set the proxy (the effective proxy is read here, as
    // refusing the option in setOption() alone would not stop trusted code from setting it).  inproc:// never uses a
    // proxy, so the proxy check is skipped for it (a set proxy must not block an in-process connection).
    if (!zmq_has_prefix(endpoint, "inproc://", 9)) {
        QoreSandboxManagerHelper smh(QoreSandboxManagerHelper::Policy);
        if (smh && smh.get()->networkRestricts()) {
            char proxy[1024];
            size_t psz = sizeof proxy;
            int grc = getSocketOption(ZMQ_SOCKS_PROXY, proxy, &psz);
            // a terminated context (ETERM) is a socket error, not a policy refusal
            if (grc && errno == ETERM) {
                zmq_error(xsink, err, "failed to connect to \"%s\"", endpoint);
                return -1;
            }
            // fail closed: a proxy that is set (psz > 1) routes the connection through the proxy's own address, and a
            // value that cannot be read cannot be verified; either way the connection is refused.  The value is not
            // shown (trusted code may have set it; the caller did not give it).
            if (grc || psz > 1) {
                xsink->raiseException("NETWORK-ACCESS-DENIED", "this socket has a SOCKS proxy set (ZMQ_SOCKS_PROXY), "
                    "so the connection would be opened by the proxy to an address that was not checked here; "
                    "connecting through a SOCKS proxy is refused where the network is restricted");
                return -1;
            }
        }
    }

    // Check network access for sandbox; a connection uses the address that was checked
    std::string use;
    if (checkEndpoint(endpoint, false, use, xsink)) {
        return -1;
    }

    // the endpoint as given can be disconnected later; reserve a pending map entry before the library call so that a
    // live connection never lacks an entry (exception safe).  As in bind(), the entry is pending with a unique id, so
    // another thread's endEndpoint() skips it and cannot erase it from under this connect; it is committed by id below.
    bool mapped = use != endpoint;
    unsigned long id = mapped ? reserveEndpoint(connected_endpoints, endpoint, use) : 0;

    // NOTE: zmq_connect() is not affected by EINTR
    int rc = zmq_connect(sock, use.c_str());
    if (rc) {
        zmq_error(xsink, err, "failed to connect to \"%s\"", endpoint);
        if (mapped) {
            finishEndpoint(connected_endpoints, id, false, nullptr);
        }
        return rc;
    }
    if (mapped) {
        finishEndpoint(connected_endpoints, id, true, nullptr);
    }
    return 0;
}

int QoreZSock::endEndpoint(ExceptionSink* xsink, const char* endpoint, bool is_bind) {
    endpoint_map_t& map = is_bind ? bound_endpoints : connected_endpoints;
    AutoLocker al(endpoint_lock);
    // an endpoint as given to connect() or bind() is ended with the endpoint that was used for it; an endpoint that
    // was not recorded is ended with the given text.  A pending entry (a bind/connect in progress) is skipped, so this
    // never touches an entry another thread is still creating.  libzmq can drop an endpoint on its own, so a recorded
    // entry can be stale: on a not-found error the stale entry is dropped and the next matching one is tried.
    while (true) {
        endpoint_map_t::iterator i = map.end();
        for (endpoint_map_t::iterator j = map.begin(), e = map.end(); j != e; ++j) {
            if (!j->second.pending && j->first == endpoint) {
                i = j;
                break;
            }
        }
        std::string use = i == map.end() ? std::string(endpoint) : i->second.used;
        int rc = is_bind ? zmq_unbind(sock, use.c_str()) : zmq_disconnect(sock, use.c_str());
        if (rc < 0) {
            if (errno == ENOENT && i != map.end()) {
                // the recorded endpoint is stale (libzmq already dropped it): remove it and try the next match
                map.erase(i);
                continue;
            }
            zmq_error(xsink, is_bind ? "ZSOCKET-UNBIND-ERROR" : "ZSOCKET-DISCONNECT-ERROR",
                "error in ZSocket::%s(\"%s\")", is_bind ? "unbind" : "disconnect", endpoint);
            return -1;
        }
        // libzmq ends every endpoint that was added with this used value, so erase every committed entry whose used
        // value matches it (two given texts that resolved to one address are both ended)
        for (endpoint_map_t::iterator j = map.begin(); j != map.end(); ) {
            if (!j->second.pending && j->second.used == use) {
                j = map.erase(j);
            } else {
                ++j;
            }
        }
        return 0;
    }
}
