#!/usr/bin/env qore
# -*- mode: qore; indent-tabs-mode: nil -*-
# Copyright (C) 2026 Qore Technologies, s.r.o.
# SPDX-License-Identifier: MIT
%modern
%requires zmq

# one case of zmq-connection-addresses.qtest: child.q <case> <tmp-dir>; prints the result in one line.
# No name server and no ZeroMQ peer outside this process are used: the host name lookup is a stand-in (answers.c) and
# the peers listen on loopback.  The checks are on the refusals (error code and reason text), on the numeric endpoint
# that the socket would use (ZSocket::endpoint(), set when libzmq is given the endpoint, with no data exchanged), and
# on the number of name lookups; a connection to a live peer is used only where plain TCP makes it reliable.

#! a TCP peer on a loopback address that counts the connections that arrive
class Peer {
    public {
        int port;
    }

    private {
        Socket s();
        #! the connections accepted
        list<Socket> accepted = ();
    }

    constructor(string address, int port = 0) {
        s.bindINET(address, port.toString(), True);
        s.listen(16);
        self.port = s.getSocketInfo().port;
    }

    #! waits for the next connection; returns False if none arrives in time
    bool next(timeout wait = 15s) {
        *Socket c = s.accept(wait);
        if (!c) {
            return False;
        }
        accepted += c;
        return True;
    }

    #! closes the connections accepted, which makes the client reconnect
    drop() {
        map $1.close(), accepted;
        accepted = ();
    }

    #! true if a connection is waiting to be accepted
    bool pending() {
        return s.isDataAvailable(0);
    }

    stop() {
        drop();
        s.close();
    }
}

#! runs code with the given sandbox
auto sub in_sandbox(*SandboxManager sm, code c) {
    if (!sm) {
        return c();
    }
    Program p(PO_NEW_STYLE);
    p.setSandboxManager(sm);
    p.parse("auto sub run(code c) { return c(); }", "sandbox");
    return p.callFunction("run", c);
}

#! a policy that allows connections by default (binds set explicitly so an allowed bind does not depend on the
#! default), optionally denying one range
SandboxManager sub policy(*string denied) {
    SandboxManager sm();
    sm.setNetworkDefaultPolicy(True);
    sm.setFilesystemDefaultPolicy(True);
    sm.setNetworkBindDefaultPolicy(True);
    if (denied) {
        sm.addNetworkDeniedIPRange(denied);
    }
    return sm;
}

#! a policy that denies connections by default and allows only the given range; binds are allowed explicitly, but the
#! network is restricted, so a name (interface or host) is still refused for a local address
SandboxManager sub only(string allowed) {
    SandboxManager sm();
    sm.setNetworkDefaultPolicy(False);
    sm.setFilesystemDefaultPolicy(True);
    sm.setNetworkBindDefaultPolicy(True);
    sm.addNetworkAllowedIPRange(allowed);
    return sm;
}

#! a policy that restricts the filesystem but allows the network
SandboxManager sub fsOnly() {
    SandboxManager sm();
    sm.setNetworkDefaultPolicy(True);
    sm.setNetworkBindDefaultPolicy(True);
    sm.setFilesystemDefaultPolicy(False);
    return sm;
}

#! a socket that reconnects at once
ZSocketDealer sub dealer(ZContext ctx) {
    ZSocketDealer s(ctx);
    s.setOption(ZMQ_RECONNECT_IVL, 10);
    s.setOption(ZMQ_LINGER, 0);
    return s;
}

#! runs code; returns its result or the error code and a reason flag of its exception
hash<auto> sub try_run(*SandboxManager sm, code c) {
    try {
        auto v = in_sandbox(sm, c);
        return {"err": "none", "v": v};
    } catch (hash<ExceptionInfo> ex) {
        return {"err": ex.err, "desc": ex.desc};
    }
}

#! the numeric port of an endpoint that ZSocket::endpoint() reports (the digits after the last ":"), or -1 if none
int sub port_of(*string ep) {
    *list<string> m = ep ? (ep =~ x/:([0-9]+)$/) : NOTHING;
    return m ? m[0].toInt() : -1;
}

hash<auto> sub run_case(string name, string tmp) {
    ZContext ctx();
    switch (name) {
        # a connection to a name uses the address that was checked; libzmq reconnects to that address, not the name,
        # which has another address at the second lookup
        case "connect": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            Peer p3("127.0.0.3", p1.port);
            on_exit p3.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> r = try_run(policy("127.0.0.3/32"), auto sub () { s.connect("tcp://change.test:" + p1.port); });
            bool first = p1.next();
            p1.drop();
            bool reconnected = p1.next();
            return {"err": r.err, "first": first, "reconnected": reconnected, "hits3": p3.pending(),
                "endpoint": s.endpoint() == "tcp://127.0.0.1:" + p1.port};
        }

        # one address of a name is denied: the whole endpoint is denied and nothing is given to libzmq
        case "one-denied": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> r = try_run(policy("127.0.0.3/32"), auto sub () { s.connect("tcp://mixed.test:" + p1.port); });
            return {"err": r.err, "endpoint": s.endpoint() ?? "none", "hits": p1.pending()};
        }

        # a host name rule works because the check is given the name: an allowed host connects, a literal address that
        # the rule does not name is denied
        case "name-allowed": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            SandboxManager sm();
            sm.setNetworkDefaultPolicy(False);
            sm.addNetworkAllowedHost("same.test");
            ZSocketDealer s = dealer(ctx);
            hash<auto> r = try_run(sm, auto sub () { s.connect("tcp://same.test:" + p1.port); });
            bool got = p1.next();
            ZSocketDealer s2 = dealer(ctx);
            hash<auto> literal = try_run(sm, auto sub () { s2.connect("tcp://127.0.0.1:" + p1.port); });
            return {"err": r.err, "got": got, "literal": literal.err};
        }

        # the lookup uses the socket's address family: an IPv6-only name needs ZMQ_IPV6, and the endpoint keeps the
        # scope of a scoped address
        case "ipv6": {
            Peer p6;
            try {
                p6 = new Peer("::1");
            } catch (hash<ExceptionInfo> ex) {
                return {"skip": True};
            }
            on_exit p6.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> no6 = try_run(policy("127.0.0.3/32"), auto sub () { s.connect("tcp://six.test:" + p6.port); });
            s.setOption(ZMQ_IPV6, True);
            hash<auto> r = try_run(policy("127.0.0.3/32"), auto sub () { s.connect("tcp://six.test:" + p6.port); });
            bool got = p6.next();
            ZSocketDealer sc = dealer(ctx);
            sc.setOption(ZMQ_IPV6, True);
            try_run(policy("127.0.0.3/32"), auto sub () { sc.connect("tcp://scope.test:" + p6.port); });
            # a numeric IPv6 literal needs ZMQ_IPV6: without it the endpoint is refused
            ZSocketDealer sl = dealer(ctx);
            hash<auto> lit6 = try_run(policy("127.0.0.3/32"), auto sub () { sl.connect("tcp://[::1]:" + p6.port); });
            return {"no6": no6.err, "err": r.err, "got": got, "endpoint": s.endpoint() == "tcp://[::1]:" + p6.port,
                "scoped": sc.endpoint() == "tcp://[fe80::1%1]:" + p6.port, "lit6": lit6.err};
        }

        # "*" is checked as the address that libzmq really binds given ZMQ_IPV6: 0.0.0.0 without it, "::" with it; the
        # policy denies the IPv6 any-address only.  unbind() by the text as given ("tcp://*:*") works because the
        # endpoint that libzmq reports for the bind (with the bound port) is recorded for it.
        case "star": {
            SandboxManager sm = policy("::/128");
            ZSocketRouter s4(ctx);
            hash<auto> four = try_run(sm, auto sub () { return s4.bind("tcp://*:*"); });
            hash<auto> unbind = try_run(NOTHING, auto sub () { s4.unbind("tcp://*:*"); });
            ZSocketRouter s6(ctx);
            s6.setOption(ZMQ_IPV6, True);
            hash<auto> six = try_run(sm, auto sub () { return s6.bind("tcp://*:*"); });
            return {"four": four.err, "four_endpoint": (s4.endpoint() ?? "") =~ /^tcp:\/\/0\.0\.0\.0:[0-9]+$/,
                "unbind": unbind.err, "six": six.err, "six_denied": (six.desc ?? "") =~ /::/};
        }

        # a local source address: a numeric source is accepted and used as given; an interface name or a host name as
        # the source is refused where binding is restricted
        case "source": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> numeric = try_run(policy("127.0.0.3/32"), auto sub () {
                s.connect(sprintf("tcp://127.0.0.1:0;change.test:%d", p1.port));
            });
            ZSocketDealer si = dealer(ctx);
            hash<auto> iface = try_run(policy("127.0.0.3/32"), auto sub () {
                si.connect(sprintf("tcp://lo:0;change.test:%d", p1.port));
            });
            ZSocketDealer sn = dealer(ctx);
            hash<auto> hostname = try_run(policy("127.0.0.3/32"), auto sub () {
                sn.connect(sprintf("tcp://src.test:0;change.test:%d", p1.port));
            });
            return {"numeric": numeric.err,
                "numeric_endpoint": s.endpoint() == sprintf("tcp://127.0.0.1:0;127.0.0.1:%d", p1.port),
                "iface": iface.err, "iface_desc": (iface.desc ?? "") =~ /interface name/,
                "hostname": hostname.err, "iface_endpoint": si.endpoint() ?? "none"};
        }

        # a bind uses a numeric address as given; an interface name or a host name is refused where binding is
        # restricted; unbind() with the endpoint as given still works, a second unbind fails
        case "bind": {
            ZSocketRouter s(ctx);
            hash<auto> r = try_run(only("127.0.0.1/32"), auto sub () { return s.bind("tcp://127.0.0.1:*"); });
            *string ep = s.endpoint();
            bool reached;
            if (r.v) {
                Socket c();
                c.connect("127.0.0.1:" + r.v, 15s);
                reached = True;
                c.close();
            }
            hash<auto> unbind = try_run(NOTHING, auto sub () { s.unbind(ep); });
            hash<auto> again = try_run(NOTHING, auto sub () { s.unbind(ep); });
            ZSocketRouter si(ctx);
            hash<auto> iface = try_run(only("127.0.0.1/32"), auto sub () { return si.bind("tcp://lo:*"); });
            ZSocketRouter sh(ctx);
            hash<auto> hostname = try_run(only("127.0.0.1/32"), auto sub () { return sh.bind("tcp://change.test:*"); });
            return {"err": r.err, "endpoint": ep == "tcp://127.0.0.1:" + r.v, "reached": reached,
                "unbind": unbind.err, "again": again.err, "iface": iface.err, "hostname": hostname.err,
                "iface_endpoint": si.endpoint() ?? "none"};
        }

        # disconnect() accepts the endpoint as given to connect() or the numeric endpoint that was used; a repeat is
        # refused.  change.test returns a different address on its second lookup, so disconnect by the given name is
        # accepted only because the address that was used is recorded for it
        case "disconnect": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            string ep = "tcp://change.test:" + p1.port;
            ZSocketDealer s = dealer(ctx);
            try_run(policy("127.0.0.3/32"), auto sub () { s.connect(ep); });
            hash<auto> given = try_run(NOTHING, auto sub () { s.disconnect(ep); });
            hash<auto> again = try_run(NOTHING, auto sub () { s.disconnect(ep); });
            # a stable name: disconnect by the used numeric address also works
            string sep = "tcp://same.test:" + p1.port;
            string used = "tcp://127.0.0.1:" + p1.port;
            ZSocketDealer s2 = dealer(ctx);
            try_run(policy("127.0.0.3/32"), auto sub () { s2.connect(sep); });
            hash<auto> by_used = try_run(NOTHING, auto sub () { s2.disconnect(used); });
            hash<auto> gone = try_run(NOTHING, auto sub () { s2.disconnect(sep); });
            return {"given": given.err, "again": again.err, "by_used": by_used.err, "gone": gone.err};
        }

        # without a sandbox the endpoint is given to libzmq as it is
        case "no-sandbox": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer s = dealer(ctx);
            string ep = "tcp://pair.test:" + p1.port;
            s.connect(ep);
            bool got = p1.next();
            hash<auto> disc = try_run(NOTHING, auto sub () { s.disconnect(ep); });
            return {"got": got, "endpoint": s.endpoint() == ep, "disconnect": disc.err};
        }

        # ws:// and wss:// are refused where the network is restricted, and used as given where it is not
        case "ws": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> ws = try_run(policy("127.0.0.3/32"), auto sub () {
                s.connect("ws://change.test:" + p1.port + "/x");
            });
            ZSocketDealer s2 = dealer(ctx);
            hash<auto> wss = try_run(policy("127.0.0.3/32"), auto sub () {
                s2.connect("wss://good.test:" + p1.port + "/x");
            });
            # not restricting: ws:// is used as given (a numeric host so no lookup is needed)
            SandboxManager open();
            open.setNetworkDefaultPolicy(True);
            ZSocketDealer s3 = dealer(ctx);
            string ep = "ws://127.0.0.1:" + p1.port + "/x";
            hash<auto> ws_open = try_run(open, auto sub () { s3.connect(ep); });
            return {"ws": ws.err, "ws_desc": (ws.desc ?? "") =~ /address that was checked/, "wss": wss.err,
                "ws_open": ws_open.err, "ws_open_endpoint": s3.endpoint() == ep};
        }

        # ipc:// is refused where the network or the filesystem is restricted, and used as given where neither is
        case "ipc": {
            string sock = tmp + DirSep + "ipc.sock";
            ZSocketRouter sn(ctx);
            hash<auto> net = try_run(policy("127.0.0.3/32"), auto sub () { return sn.bind("ipc://" + sock); });
            ZSocketRouter sf(ctx);
            hash<auto> fs = try_run(fsOnly(), auto sub () { return sf.bind("ipc://" + sock); });
            ZSocketRouter so(ctx);
            hash<auto> open = try_run(NOTHING, auto sub () { return so.bind("ipc://" + sock); });
            return {"net": net.err, "net_desc": (net.desc ?? "") =~ /path that libzmq would use cannot be checked/,
                "fs": fs.err, "open": open.err, "open_endpoint": so.endpoint() == "ipc://" + sock};
        }

        # pgm:// and epgm:// are refused where the network is restricted, and not refused by the sandbox where it is not
        case "pgm": {
            ZSocketDealer sr(ctx);
            hash<auto> restricted = try_run(policy("127.0.0.3/32"), auto sub () {
                sr.connect("epgm://lo;239.0.0.1:5000");
            });
            ZSocketDealer so(ctx);
            hash<auto> open = try_run(NOTHING, auto sub () { so.connect("epgm://lo;239.0.0.1:5000"); });
            return {"restricted": restricted.err,
                "restricted_desc": (restricted.desc ?? "") =~ /address that libzmq would use cannot be checked/,
                "open_refused": open.err == "NETWORK-ACCESS-DENIED"};
        }

        # a SOCKS proxy is checked when it is set and the connection uses the checked address; a connection from
        # restricted code through a proxy is refused whoever set the proxy, but one without a proxy is not
        case "socks": {
            ZSocketDealer s = dealer(ctx);
            hash<auto> set = try_run(policy("127.0.0.3/32"), auto sub () {
                s.setOption(ZMQ_SOCKS_PROXY, "proxy.test:1080");
            });
            ZSocketDealer sd = dealer(ctx);
            hash<auto> set_denied = try_run(policy("127.0.0.3/32"), auto sub () {
                sd.setOption(ZMQ_SOCKS_PROXY, "mixed.test:1080");
            });
            # a proxy value with a source part (";") is refused where the network is restricted
            ZSocketDealer ss = dealer(ctx);
            hash<auto> set_semi = try_run(policy("127.0.0.3/32"), auto sub () {
                ss.setOption(ZMQ_SOCKS_PROXY, "127.0.0.1:0;proxy.test:1080");
            });
            # a proxy value with "@" (as in "user:password@host") is refused before any lookup, and the value is not
            # shown in the error (no part of the credentials appears)
            ZSocketDealer sa = dealer(ctx);
            hash<auto> set_at = try_run(policy("127.0.0.3/32"), auto sub () {
                sa.setOption(ZMQ_SOCKS_PROXY, "user:password@proxy.test:1080");
            });
            # a proxy set by trusted code, then a connect from restricted code: refused
            ZSocketDealer sc = dealer(ctx);
            sc.setOption(ZMQ_SOCKS_PROXY, "127.0.0.1:1080");
            hash<auto> conn = try_run(policy("127.0.0.9/32"), auto sub () { sc.connect("tcp://127.0.0.2:5555"); });
            # the same restriction, no proxy: the connection is made
            ZSocketDealer snp = dealer(ctx);
            hash<auto> no_proxy = try_run(policy("127.0.0.9/32"), auto sub () { snp.connect("tcp://127.0.0.2:5555"); });
            # an over-long proxy value cannot be read to verify it: the connect check fails closed and refuses
            ZSocketDealer sl = dealer(ctx);
            sl.setOption(ZMQ_SOCKS_PROXY, strmul("a", 1200) + ":1080");
            hash<auto> long_conn = try_run(policy("127.0.0.9/32"), auto sub () { sl.connect("tcp://127.0.0.2:5555"); });
            # a set proxy does not block an in-process connection: inproc:// never uses a proxy, so it is allowed
            ZSocketRep inp(ctx);
            inp.bind("inproc://proxied-" + getpid());
            ZSocketDealer sip = dealer(ctx);
            sip.setOption(ZMQ_SOCKS_PROXY, "127.0.0.1:1080");
            hash<auto> proxy_inproc = try_run(policy("127.0.0.9/32"), auto sub () {
                sip.connect("inproc://proxied-" + getpid());
            });
            return {"set": set.err, "option": s.getOption(ZMQ_SOCKS_PROXY), "set_denied": set_denied.err,
                "set_semi": set_semi.err, "set_semi_desc": (set_semi.desc ?? "") =~ /";"/,
                "set_at": set_at.err, "set_at_novalue": !((set_at.desc ?? "") =~ /password/),
                "conn": conn.err, "conn_desc": (conn.desc ?? "") =~ /SOCKS proxy/,
                "no_proxy": no_proxy.err, "no_proxy_endpoint": snp.endpoint() == "tcp://127.0.0.2:5555",
                "long_conn": long_conn.err, "proxy_inproc": proxy_inproc.err};
        }

        # an endpoint with more than one ";" is refused; one with a single source part is accepted and both the source
        # and the destination name the addresses that were checked
        case "multi-semi": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer sm2 = dealer(ctx);
            hash<auto> two = try_run(policy("127.0.0.3/32"), auto sub () {
                sm2.connect(sprintf("tcp://127.0.0.1:0;127.0.0.1:1;change.test:%d", p1.port));
            });
            ZSocketDealer s1 = dealer(ctx);
            hash<auto> one = try_run(policy("127.0.0.3/32"), auto sub () {
                s1.connect(sprintf("tcp://127.0.0.1:0;change.test:%d", p1.port));
            });
            return {"two": two.err, "two_desc": (two.desc ?? "") =~ /more than one/, "one": one.err,
                "one_endpoint": s1.endpoint() == sprintf("tcp://127.0.0.1:0;127.0.0.1:%d", p1.port)};
        }

        # an endpoint longer than libzmq can report back is refused where the network is restricted; a long inproc name
        # is accepted where it is not (the length limit applies only under a policy, and the parse never recurses)
        case "too-long": {
            ZSocketDealer sl = dealer(ctx);
            hash<auto> long_ep = try_run(policy("127.0.0.3/32"), auto sub () {
                sl.connect("tcp://127.0.0.1:" + strmul("0", 2000) + "5555");
            });
            # a very long port with no policy must not crash and must parse in bounded time (no std::regex recursion)
            ZSocketDealer sn = dealer(ctx);
            hash<auto> no_policy = try_run(NOTHING, auto sub () {
                sn.connect("tcp://127.0.0.1:" + strmul("0", 100000) + "1");
            });
            # a long inproc name is accepted where the network is not restricted
            ZSocketRep si(ctx);
            hash<auto> inproc = try_run(NOTHING, auto sub () { return si.bind("inproc://" + strmul("n", 2000)); });
            return {"long_ep": long_ep.err, "long_desc": (long_ep.desc ?? "") =~ /too long/, "no_policy": no_policy.err,
                "inproc": inproc.err};
        }

        # a udp:// interface: a numeric interface is accepted, an interface name and an interface with a port are
        # refused where binding is restricted, and a multicast bind (an interface part on a bind) is refused
        case "udp-iface": {
            ZSocketRadio sr(ctx);
            hash<auto> numeric = try_run(policy("127.0.0.3/32"), auto sub () {
                return sr.connect("udp://127.0.0.1;239.0.0.1:5555");
            });
            ZSocketRadio sn(ctx);
            hash<auto> iface = try_run(only("127.0.0.1/32"), auto sub () { return sn.connect("udp://lo;127.0.0.2:5555"); });
            ZSocketRadio sp(ctx);
            hash<auto> port = try_run(policy("127.0.0.3/32"), auto sub () {
                return sp.connect("udp://127.0.0.1:1;127.0.0.2:5555");
            });
            ZSocketDish sb(ctx);
            hash<auto> mbind = try_run(policy("127.0.0.3/32"), auto sub () { return sb.bind("udp://lo;239.0.0.1:5555"); });
            # a bind directly to a numeric multicast group is refused (the address libzmq binds is not the group)
            ZSocketDish sg(ctx);
            hash<auto> gbind = try_run(policy("127.0.0.3/32"), auto sub () { return sg.bind("udp://239.0.0.1:5555"); });
            return {"numeric": numeric.err, "iface": iface.err, "port": port.err,
                "port_desc": (port.desc ?? "") =~ /interface cannot have a port/, "mbind": mbind.err,
                "gbind": gbind.err, "gbind_desc": (gbind.desc ?? "") =~ /multicast/};
        }

        # the port (and IPv6 zone) is validated: an endpoint whose port is not a plain number is refused; a clean
        # endpoint with an allowed port is accepted and used as given, and a forbidden port is denied
        case "port": {
            Peer p6;
            try {
                p6 = new Peer("::1");
            } catch (hash<ExceptionInfo> ex) {
                return {"skip": True};
            }
            on_exit p6.stop();
            # allow only the peer's port; port 9999 is then forbidden
            SandboxManager sm();
            sm.setNetworkDefaultPolicy(True);
            sm.setFilesystemDefaultPolicy(True);
            sm.setNetworkBindDefaultPolicy(True);
            sm.addNetworkAllowedPort(p6.port);
            # an endpoint whose port is not a plain number is refused
            ZSocketDealer sc(ctx);
            sc.setOption(ZMQ_LINGER, 0);
            sc.setOption(ZMQ_IPV6, True);
            hash<auto> badport = try_run(sm, auto sub () {
                sc.connect(sprintf("tcp://[::1%%1]:%d]:9999", p6.port));
            });
            # a clean endpoint with the allowed port is accepted and used as given
            ZSocketDealer sg(ctx);
            sg.setOption(ZMQ_LINGER, 0);
            sg.setOption(ZMQ_IPV6, True);
            hash<auto> clean = try_run(sm, auto sub () { sg.connect(sprintf("tcp://[::1]:%d", p6.port)); });
            # a connect to a forbidden port is denied
            ZSocketDealer sf(ctx);
            sf.setOption(ZMQ_LINGER, 0);
            sf.setOption(ZMQ_IPV6, True);
            hash<auto> forbidden = try_run(sm, auto sub () { sf.connect("tcp://[::1]:9999"); });
            return {"badport": badport.err, "badport_desc": (badport.desc ?? "") =~ /not a valid port/,
                "clean": clean.err, "clean_endpoint": sg.endpoint() == sprintf("tcp://[::1]:%d", p6.port),
                "forbidden": forbidden.err};
        }

        # a present but non-restricting sandbox changes nothing: a host name is passed to libzmq unchanged, not
        # rewritten to a numeric address and not refused
        case "non-restricting": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            SandboxManager sm();
            sm.setNetworkDefaultPolicy(True);
            sm.setFilesystemDefaultPolicy(True);
            ZSocketDealer s = dealer(ctx);
            string ep = "tcp://pair.test:" + p1.port;
            hash<auto> r = try_run(sm, auto sub () { s.connect(ep); });
            bool got = p1.next();
            return {"err": r.err, "endpoint_unchanged": s.endpoint() == ep, "got": got};
        }

        # attach() with no endpoints does nothing (it crashed the process before)
        case "attach-none": {
            ZSocketDealer s(ctx);
            s.attach();
            s.attach(NOTHING, True);
            return {"done": True};
        }

        # attach() with a list of endpoints checks each one: an allowed connect endpoint is used (numeric address kept),
        # a denied one in the list refuses the whole call
        case "attach-list": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> ok = try_run(policy("127.0.0.3/32"), auto sub () {
                s.attach(sprintf(">tcp://same.test:%d,>tcp://127.0.0.1:%d", p1.port, p1.port));
            });
            bool got = p1.next();
            ZSocketDealer sd = dealer(ctx);
            hash<auto> denied = try_run(policy("127.0.0.3/32"), auto sub () {
                sd.attach(sprintf(">tcp://127.0.0.1:%d,>tcp://mixed.test:%d", p1.port, p1.port));
            });
            return {"ok": ok.err, "got": got, "endpoint": s.endpoint() == sprintf("tcp://127.0.0.1:%d", p1.port),
                "denied": denied.err};
        }

        # with ZMQ_IPV6 the unspecified IPv6 address (however written) and "*" bind the same dual-stack socket, which
        # also accepts IPv4, so a policy that denies the IPv4 wildcard refuses them all; a policy that allows both
        # wildcards accepts "[::]" and uses it as given
        case "ipv6-unspec": {
            try {
                Peer p6("::1");
                p6.stop();
            } catch (hash<ExceptionInfo> ex) {
                return {"skip": True};
            }
            SandboxManager deny4();
            deny4.setNetworkDefaultPolicy(True);
            deny4.setFilesystemDefaultPolicy(True);
            deny4.setNetworkBindDefaultPolicy(True);
            deny4.addNetworkDeniedIPRange("0.0.0.0/32");
            hash<auto> res;
            foreach string ep in (("tcp://*:*", "tcp://[::]:*", "tcp://:::*", "tcp://[0:0::0]:0")) {
                ZSocketRouter s(ctx);
                s.setOption(ZMQ_IPV6, True);
                res{ep} = try_run(deny4, auto sub () { return s.bind(ep); }).err;
            }
            ZSocketDealer ss(ctx);
            ss.setOption(ZMQ_IPV6, True);
            ss.setOption(ZMQ_LINGER, 0);
            string source = try_run(deny4, auto sub () { ss.connect("tcp://[::]:0;127.0.0.1:5555"); }).err;
            SandboxManager allow();
            allow.setNetworkDefaultPolicy(True);
            allow.setFilesystemDefaultPolicy(True);
            allow.setNetworkBindDefaultPolicy(True);
            ZSocketRouter sa(ctx);
            sa.setOption(ZMQ_IPV6, True);
            hash<auto> ok = try_run(allow, auto sub () { return sa.bind("tcp://[::]:*"); });
            return {"star": res."tcp://*:*", "brackets": res."tcp://[::]:*", "colons": res."tcp://:::*",
                "compressed": res."tcp://[0:0::0]:0", "source": source, "ok": ok.err,
                "ok_endpoint": (sa.endpoint() ?? "") =~ /^tcp:\/\/\[::\]:[0-9]+$/};
        }

        # the source part of a connection is a bind: where only binding is restricted it is checked as a bind, so a
        # source on a loopback address is refused when binds are denied; the same connection without a source, and a
        # numeric bind, show the bind policy is what refuses it
        case "bind-gate": {
            SandboxManager bd();
            bd.setNetworkDefaultPolicy(True);
            bd.setFilesystemDefaultPolicy(True);
            bd.setNetworkBindDefaultPolicy(False);
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer ssrc = dealer(ctx);
            hash<auto> source = try_run(bd, auto sub () {
                ssrc.connect(sprintf("tcp://127.0.0.1:0;127.0.0.1:%d", p1.port));
            });
            ZSocketDealer sno = dealer(ctx);
            hash<auto> nosource = try_run(bd, auto sub () { sno.connect(sprintf("tcp://127.0.0.1:%d", p1.port)); });
            bool got = p1.next();
            ZSocketRouter sb(ctx);
            hash<auto> bind = try_run(bd, auto sub () { return sb.bind("tcp://127.0.0.1:*"); });
            return {"source": source.err, "nosource": nosource.err, "got": got, "bind": bind.err};
        }

        # an IPv6 source address must be in brackets: an unbracketed IPv6 source is refused (libzmq would accept it but
        # the check cannot tell the address from a port), a bracketed one is accepted and used as given
        case "src-ipv6": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            ZSocketDealer su = dealer(ctx);
            su.setOption(ZMQ_IPV6, True);
            hash<auto> unbracketed = try_run(policy("127.0.0.3/32"), auto sub () {
                su.connect(sprintf("tcp://::1:0;127.0.0.1:%d", p1.port));
            });
            ZSocketDealer sb = dealer(ctx);
            sb.setOption(ZMQ_IPV6, True);
            hash<auto> bracketed = try_run(policy("127.0.0.3/32"), auto sub () {
                sb.connect(sprintf("tcp://[::1]:0;127.0.0.1:%d", p1.port));
            });
            return {"unbracketed": unbracketed.err, "bracketed": bracketed.err,
                "bracketed_endpoint": sb.endpoint() == sprintf("tcp://[::1]:0;127.0.0.1:%d", p1.port)};
        }

        # an unknown transport cannot be checked, so it is refused where the network is restricted; inproc:// needs no
        # network access and is accepted under the same policy
        case "unknown-transport": {
            ZSocketDealer s = dealer(ctx);
            hash<auto> unknown = try_run(policy("127.0.0.3/32"), auto sub () { s.connect("foo://bar:123"); });
            ZSocketRep si(ctx);
            hash<auto> inproc = try_run(policy("127.0.0.3/32"), auto sub () {
                return si.bind("inproc://ok-" + getpid());
            });
            return {"unknown": unknown.err, "inproc": inproc.err};
        }

        # where only binding is restricted (connections are free), a connection destination that is a name is left as
        # given and not looked up, while a bind is still refused
        case "dest-free": {
            SandboxManager bd();
            bd.setNetworkDefaultPolicy(True);
            bd.setFilesystemDefaultPolicy(True);
            bd.setNetworkBindDefaultPolicy(False);
            ZSocketDealer s = dealer(ctx);
            string ep = "tcp://pair.test:5555";
            hash<auto> conn = try_run(bd, auto sub () { s.connect(ep); });
            ZSocketRouter sb(ctx);
            hash<auto> bind = try_run(bd, auto sub () { return sb.bind("tcp://127.0.0.1:*"); });
            return {"conn": conn.err, "endpoint_unchanged": s.endpoint() == ep, "bind": bind.err};
        }

        # two given names that resolve to one address are both recorded; ending one ends the shared connection and both
        # records, so ending the other then fails; after a fresh connection it can be ended again
        case "endpoint-map": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            string a = "tcp://same.test:" + p1.port;
            string b = "tcp://pair.test:" + p1.port;
            ZSocketDealer s = dealer(ctx);
            try_run(policy("127.0.0.3/32"), auto sub () { s.connect(a); });
            try_run(policy("127.0.0.3/32"), auto sub () { s.connect(b); });
            hash<auto> first = try_run(NOTHING, auto sub () { s.disconnect(a); });
            hash<auto> other = try_run(NOTHING, auto sub () { s.disconnect(b); });
            try_run(policy("127.0.0.3/32"), auto sub () { s.connect(b); });
            hash<auto> again = try_run(NOTHING, auto sub () { s.disconnect(b); });
            return {"first": first.err, "other": other.err, "again": again.err};
        }

        # two names that resolve to different addresses are recorded independently: each can be ended by its own given
        # text (the records are kept apart by a unique id, not merged)
        case "connect-ids": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            string a = "tcp://same.test:" + p1.port;
            string b = "tcp://order.test:" + p1.port;
            ZSocketDealer s = dealer(ctx);
            try_run(policy("127.0.0.99/32"), auto sub () { s.connect(a); });
            try_run(policy("127.0.0.99/32"), auto sub () { s.connect(b); });
            hash<auto> dis_b = try_run(NOTHING, auto sub () { s.disconnect(b); });
            hash<auto> dis_a = try_run(NOTHING, auto sub () { s.disconnect(a); });
            return {"dis_b": dis_b.err, "dis_a": dis_a.err};
        }

        # a mapped bind that fails (the port is already bound) rolls back only its own record: a mapped bind that
        # succeeded on the same socket can still be unbound by its given text (a restricting policy maps "*")
        case "bind-rollback": {
            ZSocketRouter s(ctx);
            hash<auto> ok = try_run(policy("127.0.0.99/32"), auto sub () { return s.bind("tcp://*:*"); });
            # a second socket holds a loopback port; binding "*" on that port then fails (0.0.0.0 overlaps 127.0.0.1)
            ZSocketRouter holder(ctx);
            int hp = try_run(policy("127.0.0.99/32"), auto sub () { return holder.bind("tcp://127.0.0.1:*"); }).v;
            hash<auto> failed = try_run(policy("127.0.0.99/32"), auto sub () { return s.bind("tcp://*:" + hp); });
            hash<auto> unbind = try_run(NOTHING, auto sub () { s.unbind("tcp://*:*"); });
            return {"ok": ok.err, "failed": failed.err, "unbind": unbind.err};
        }

        # a host name the policy can never allow is refused before any lookup (no name is sent to the resolver); an
        # allowed host name is looked up once
        case "no-lookup-denied": {
            Peer p1("127.0.0.1");
            on_exit p1.stop();
            SandboxManager sm();
            sm.setNetworkDefaultPolicy(False);
            sm.addNetworkAllowedHost("same.test");
            ZSocketDealer sd = dealer(ctx);
            hash<auto> denied = try_run(sm, auto sub () { sd.connect("tcp://other.test:" + p1.port); });
            return {"denied": denied.err};
        }

        # trailing text after a bracketed IPv6 address (between "]" and the port) is refused; "*" as a connection
        # destination is refused (it names local interfaces, not a destination), while a numeric destination is used
        case "bracket-star": {
            ZSocketDealer st = dealer(ctx);
            hash<auto> trailing = try_run(policy("127.0.0.3/32"), auto sub () { st.connect("tcp://[::1]x:5555"); });
            ZSocketDealer sd = dealer(ctx);
            hash<auto> star = try_run(policy("127.0.0.3/32"), auto sub () { sd.connect("tcp://*:5555"); });
            ZSocketDealer sn = dealer(ctx);
            hash<auto> numeric = try_run(policy(), auto sub () { sn.connect("tcp://127.0.0.1:5555"); });
            return {"trailing": trailing.err, "star": star.err,
                "star_desc": (star.desc ?? "") =~ /destination/, "numeric": numeric.err,
                "numeric_endpoint": sn.endpoint() == "tcp://127.0.0.1:5555"};
        }

        # the endpoint names the first address of a name that the socket can use (the order of the answers is kept)
        case "order": {
            Peer p5("127.0.0.5");
            on_exit p5.stop();
            ZSocketDealer s = dealer(ctx);
            hash<auto> r = try_run(policy("127.0.0.99/32"), auto sub () { s.connect("tcp://order.test:" + p5.port); });
            return {"err": r.err, "endpoint": s.endpoint() == "tcp://127.0.0.5:" + p5.port};
        }

        # a udp:// connection by a numeric address is recorded, and disconnect() by the given text still works
        case "udp-end": {
            ZSocketRadio s(ctx);
            string ep = "udp://127.0.0.1;239.0.0.1:5555";
            hash<auto> conn = try_run(policy("127.0.0.3/32"), auto sub () { return s.connect(ep); });
            hash<auto> disc = try_run(NOTHING, auto sub () { s.disconnect(ep); });
            return {"conn": conn.err, "disc": disc.err};
        }

        # the bind path parses the port too (no std::regex): with a policy an out-of-range port is refused cleanly, and
        # a very long port with no policy must not crash or hang (it is passed to libzmq, which uses atoi)
        case "long-bind": {
            ZSocketRouter sr(ctx);
            hash<auto> range = try_run(policy("127.0.0.3/32"), auto sub () { return sr.bind("tcp://127.0.0.1:70000"); });
            ZSocketRouter sn(ctx);
            hash<auto> huge = try_run(NOTHING, auto sub () {
                return sn.bind("tcp://127.0.0.1:" + strmul("0", 100000) + "1");
            });
            return {"range": range.err, "range_desc": (range.desc ?? "") =~ /0 - 65535/,
                "huge_bounded": huge.err == "none" || huge.err == "ZSOCKET-BIND-ERROR"};
        }

        # the port that bind() returns is the port that endpoint() reports.  The exception-safe commit moves the
        # reported endpoint into the map with std::string::swap (it empties the local copy), so the port MUST be read
        # before the commit; reading it after returns 0 (the passed "*"/"0" text) for a dynamic port whose address the
        # policy rewrote.  Under a restricting policy a dynamic port is checked in two rewritten forms - the wildcard
        # host "*" (bound as 0.0.0.0) and the shortened literal "127.1" (bound as 127.0.0.1) - and must come back as a
        # live port equal to endpoint()'s, not 0.  A given (non-dynamic) port in a rewritten form must come back as
        # that very port (it is returned without reading the socket back, so a shared socket never leaks another
        # thread's port).
        case "bind-return-port": {
            SandboxManager sm = policy("10.9.9.0/24");
            # wildcard host, dynamic port: rewritten "*" -> endpoint 0.0.0.0:<port>
            ZSocketRouter sw(ctx);
            hash<auto> wild = try_run(sm, auto sub () { return sw.bind("tcp://*:*"); });
            # shortened literal host, dynamic port: rewritten "127.1" -> endpoint 127.0.0.1:<port>
            ZSocketRouter sl(ctx);
            hash<auto> lit = try_run(sm, auto sub () { return sl.bind("tcp://127.1:*"); });
            # a given (non-dynamic) port in a rewritten form: a Qore Socket harvests a free port and is closed, which
            # fully releases it synchronously (a ZSocket closes its libzmq listener asynchronously in another thread,
            # so rebinding its port at once can flake with EADDRINUSE); a fresh socket then binds that number in the
            # shortened-literal form
            int given_port;
            {
                Socket s();
                s.bindINET("127.0.0.1", "0");
                given_port = s.getSocketInfo().port;
                s.close();
            }
            ZSocketRouter sg(ctx);
            hash<auto> given = try_run(sm, auto sub () { return sg.bind("tcp://127.1:" + given_port); });
            return {
                "wild": wild.err, "wild_match": wild.v === port_of(sw.endpoint()) && wild.v > 0,
                "lit": lit.err, "lit_match": lit.v === port_of(sl.endpoint()) && lit.v > 0,
                "given": given.err, "given_match": given.v === given_port && port_of(sg.endpoint()) === given_port,
            };
        }
    }
    throw "CASE", name;
}

try {
    printf("RESULT %y\n", run_case(ARGV[0], ARGV[1]));
} catch (hash<ExceptionInfo> ex) {
    printf("ERROR %s: %s (line %d)\n", ex.err, ex.desc, ex.line);
    exit(1);
}
