/* -*- mode: c++; indent-tabs-mode: nil -*- */
/** @file QC_ZSocket.h defines the c++ implementation of the Qore ZSocket class */
/*
    QC_ZSocket.h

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

#ifndef _QORE_ZMQ_QC_ZSOCKET_H

#define _QORE_ZMQ_QC_ZSOCKET_H

#include "zmq-module.h"

#include "QC_ZContext.h"

#include <atomic>
#include <map>
#include <string>

#ifndef DEBUG
#define ZSOCK_NOCHECK 1
#endif


class QoreZSock : public AbstractZmqThreadLocalData {
public:
    // creates the object
    DLLLOCAL QoreZSock(QoreZContext& ctx, int type, ExceptionSink* xsink) : sock(zmq_socket(*ctx, type)), ctx(&ctx) {
        // the socket keeps its context: zmq_ctx_term() blocks until every socket of the context is closed
        ctx.ref();
        if (!sock) {
            zmq_error(xsink, "ZSOCKET-CONSTRUCTOR-ERROR", "error creating socket");
            return;
        }

        setTimeouts();
    }

    DLLLOCAL void* operator*() {
        return sock;
    }

    DLLLOCAL const void* operator*() const {
        return sock;
    }

    // returns -1 for error (exception raised), 0 for OK
    DLLLOCAL int poll(short events, int timeout_ms, const char* meth, ExceptionSink *xsink);

    // like zsock_attach() from the czmq; returns -1 for error (exception raised), 0 for OK
    DLLLOCAL int attach(ExceptionSink *xsink, const char* endpoints, bool do_bind);

    // returns -1 for error (exception raised), >= 0 for OK, > 0 = the port bound
    DLLLOCAL int bind(ExceptionSink *xsink, const char* endpoint, const char* err = "ZSOCKET-BIND-ERROR");

    // returns -1 for error (exception raised), 0 for OK
    DLLLOCAL int connect(ExceptionSink *xsink, const char* endpoint, const char* err = "ZSOCKET-CONNECT-ERROR");

    //! disconnects an endpoint given to connect() or the endpoint that it used; returns -1 for error, 0 for OK
    DLLLOCAL int disconnect(ExceptionSink* xsink, const char* endpoint) {
        return endEndpoint(xsink, endpoint, false);
    }

    //! unbinds an endpoint given to bind() or the endpoint that it bound; returns -1 for error, 0 for OK
    DLLLOCAL int unbind(ExceptionSink* xsink, const char* endpoint) {
        return endEndpoint(xsink, endpoint, true);
    }

    //! checks the value of the ZMQ_SOCKS_PROXY option and gives the value to set
    /** With a restricting network policy, the proxy is checked as a destination and \a out names the address that was
        checked, with \a changed set to true.  Without a restricting policy nothing changes: \a changed is left false
        and the caller must set the option with the original pointer and length (so that clearing the proxy with a
        null pointer is passed through to libzmq unchanged).

        @return 0 for OK, -1 for error (exception raised)
    */
    DLLLOCAL int checkSocksProxy(const char* value, size_t len, std::string& out, bool& changed, ExceptionSink* xsink);

    // returns -1 for error (exception raised), 0 for OK
    DLLLOCAL int setIdentity(const QoreString& id, ExceptionSink* xsink) {
        TempEncodingHelper id_utf8(id, QCS_UTF8, xsink);
        if (!id_utf8)
            return -1;

        while (true) {
            int rc = zmq_setsockopt(sock, ZMQ_IDENTITY, id_utf8->c_str(), id_utf8->size());
            if (rc) {
                if (errno == EINTR)
                    continue;
                zmq_error(xsink, "ZSOCKET-SETIDENTITY-ERROR", "error setting identity \"%s\"", id_utf8->c_str());
            }
            break;
        }
        return *xsink ? -1 : 0;
    }

    // returns -1 for error, 0 for OK
    DLLLOCAL int setSocketOption(int option_name, const void* option_value, size_t option_len) {
        while (true) {
            int rc = zmq_setsockopt(sock, option_name, option_value, option_len);
            if (!rc)
                break;
            if (errno == EINTR)
                continue;
            return -1;
        }
        // thread-safe sockets do not read ZMQ_RCVTIMEO back from the socket when receiving (getSocketOption() is
        // not thread-safe), so the cached value has to track every update of the socket option here; otherwise
        // receives on such sockets would always use the default timeout set at construction
        if (option_name == ZMQ_RCVTIMEO && option_len == sizeof(int)) {
            recv_timeout_ms.store(*static_cast<const int*>(option_value), std::memory_order_relaxed);
        } else if (option_name == ZMQ_SNDTIMEO && option_len == sizeof(int)) {
            send_timeout_ms.store(*static_cast<const int*>(option_value), std::memory_order_relaxed);
        }
        return 0;
    }

    // returns -1 for error, 0 for OK
    DLLLOCAL int getSocketOption(int option_name, void* option_value, size_t* option_len) {
        while (true) {
            int rc = zmq_getsockopt(sock, option_name, option_value, option_len);
            if (!rc)
                break;
            if (errno == EINTR)
                continue;
            return -1;
        }
        return 0;
    }

    //! the error string for exceptions
    DLLLOCAL virtual const char* getErrorString() const {
        return "ZSOCKET-THREAD-ERROR";
    }

    //! returns the cached recv timeout (thread-safe to read)
    DLLLOCAL int getRecvTimeoutMs() const {
        return recv_timeout_ms.load(std::memory_order_relaxed);
    }

    //! returns the cached send timeout (thread-safe to read)
    DLLLOCAL int getSendTimeoutMs() const {
        return send_timeout_ms.load(std::memory_order_relaxed);
    }

    //! Records that the socket may have sent messages
    /** Only a socket that has sent messages can have pending messages when it is closed, so only its linger period
        affects the termination of its context
    */
    DLLLOCAL void markSent() {
        sent.store(true, std::memory_order_relaxed);
    }

    //! returns the socket type code
    virtual int getType() const = 0;

    //! returns the socket type name
    virtual const char* getTypeName() const = 0;

protected:
    DLLLOCAL virtual ~QoreZSock() {
        if (sock) {
            // the context's termination waits for the pending messages of its closed sockets within their linger
            // periods; an unknown linger period is taken as infinite
            int linger = -1;
            size_t len = sizeof linger;
            if (zmq_getsockopt(sock, ZMQ_LINGER, &linger, &len)) {
                linger = -1;
            }
            ctx->socketClosed(sent.load(std::memory_order_relaxed) ? linger : 0);
            zmq_close(sock);
        }
        // the context is terminated when it has been deleted and its last socket is closed
        ctx->deref();
    }

    DLLLOCAL void setTimeouts() {
        // set default timeout values
        int v = ZSOCK_TIMEOUT_MS;
        zmq_setsockopt(sock, ZMQ_SNDTIMEO, &v, sizeof v);
        send_timeout_ms.store(v, std::memory_order_relaxed);
        v = ZSOCK_TIMEOUT_MS;
        zmq_setsockopt(sock, ZMQ_RCVTIMEO, &v, sizeof v);
        recv_timeout_ms.store(v, std::memory_order_relaxed);
#ifdef ZMQ_CONNECT_TIMEOUT
        v = ZSOCK_TIMEOUT_MS;
        zmq_setsockopt(sock, ZMQ_CONNECT_TIMEOUT, &v, sizeof v);
#endif
        // a socket of a blocky context (the default) lingers for the default timeout instead of indefinitely (libzmq's
        // default), so that its pending messages are delivered within it; a non-blocky context gives its sockets no
        // linger period
        if (zmq_ctx_get(**ctx, ZMQ_BLOCKY) > 0) {
            v = ZSOCK_TIMEOUT_MS;
            zmq_setsockopt(sock, ZMQ_LINGER, &v, sizeof v);
        }
    }

    void* sock = nullptr;

    //! the context of the socket, referenced while the socket exists
    QoreZContext* ctx;

    //! Cached recv timeout for thread-safe sockets; updated by every ZMQ_RCVTIMEO update in setSocketOption(),
    //! as reading ZMQ_RCVTIMEO back with getSocketOption() is not thread-safe
    std::atomic<int> recv_timeout_ms{ZSOCK_TIMEOUT_MS};

    //! Cached send timeout for thread-safe sockets; updated by every ZMQ_SNDTIMEO update in setSocketOption()
    std::atomic<int> send_timeout_ms{ZSOCK_TIMEOUT_MS};

    //! true if the socket may have sent messages (see markSent())
    std::atomic<bool> sent{false};

private:
    //! an endpoint map entry: the endpoint used for the given one, plus a unique id and a "pending" mark
    /** While a bind() or connect() is in progress its entry is marked pending and carries a unique id; endEndpoint()
        skips pending entries, and bind()/connect() find their own entry again by id under the lock after the library
        call, so that the entry a bind/connect holds across the (unlocked) library call can never be erased by another
        thread's endEndpoint() on a shared CLIENT/SERVER socket (which would be a use-after-free)
    */
    struct EndpointEntry {
        std::string used;       //!< the endpoint passed to libzmq (for unbind/disconnect)
        unsigned long id;       //!< a unique id while the entry is pending, 0 once committed
        bool pending;           //!< true while a bind/connect is in progress
    };
    //! endpoints as given -> the entries that record the endpoints used for them, when a sandbox made them differ
    typedef std::multimap<std::string, EndpointEntry> endpoint_map_t;

    //! the lock for the endpoint maps
    QoreThreadLock endpoint_lock;
    //! the source of unique ids for pending endpoint entries (guarded by endpoint_lock)
    unsigned long endpoint_id = 0;
    //! connected endpoints that differ from the endpoints given
    endpoint_map_t connected_endpoints;
    //! bound endpoints (as reported by libzmq) that differ from the endpoints given
    endpoint_map_t bound_endpoints;

    //! reserves a pending entry (endpoint given -> used) under the lock and returns its unique id
    DLLLOCAL unsigned long reserveEndpoint(endpoint_map_t& map, const char* endpoint, const std::string& used) {
        AutoLocker al(endpoint_lock);
        unsigned long id = ++endpoint_id;
        map.insert(endpoint_map_t::value_type(endpoint, EndpointEntry{used, id, true}));
        return id;
    }

    //! commits a pending entry found by id (optionally replacing its used value), or erases it; returns under the lock
    /** Exception safe: the entry is marked committed (pending cleared) BEFORE its used value is replaced, and the
        replacement is a std::string::swap (no allocation, no throw), so no throwing statement remains between the
        library call and the commit.  A committed entry therefore never stays pending, and a live endpoint can always
        be ended by its given text (ruling 7).  "used" is non-const because its contents are swapped in.  */
    DLLLOCAL void finishEndpoint(endpoint_map_t& map, unsigned long id, bool keep, std::string* used) {
        AutoLocker al(endpoint_lock);
        for (endpoint_map_t::iterator i = map.begin(), e = map.end(); i != e; ++i) {
            if (i->second.pending && i->second.id == id) {
                if (!keep) {
                    map.erase(i);
                    return;
                }
                // commit first; the swap below cannot throw
                i->second.pending = false;
                i->second.id = 0;
                if (used) {
                    i->second.used.swap(*used);
                }
                return;
            }
        }
    }

    //! checks an endpoint against the sandbox and gives the endpoint to use
    /** Without a sandbox, the endpoint is used as given.  With a sandbox, every address of a host name (or of an
        interface name, for a local address) must be allowed, and the endpoint names the first address that the socket
        can use, so that a connection uses the address that was checked, also when libzmq reconnects

        @param endpoint the endpoint
        @param is_bind true for a bind, false for a connection
        @param out the endpoint to use

        @return 0 for OK, -1 for error (exception raised)
    */
    DLLLOCAL int checkEndpoint(const char* endpoint, bool is_bind, std::string& out, ExceptionSink* xsink);

    //! disconnects or unbinds an endpoint; returns -1 for error (exception raised), 0 for OK
    DLLLOCAL int endEndpoint(ExceptionSink* xsink, const char* endpoint, bool is_bind);
};

class QoreZSockBind : public QoreZSock {
public:
    // creates the object
    DLLLOCAL QoreZSockBind(QoreZContext& ctx, int type, const char* endpoint, ExceptionSink* xsink) : QoreZSock(ctx, type, xsink) {
        if (sock && endpoint && endpoint[0])
            attach(xsink, endpoint, true);
    }

    // creates the object
    DLLLOCAL QoreZSockBind(QoreZContext& ctx, int type, const QoreString* id, const char* endpoint, ExceptionSink* xsink) : QoreZSock(ctx, type, xsink) {
        if (id && !id->empty())
            setIdentity(*id, xsink);
        if (sock && endpoint && endpoint[0])
            attach(xsink, endpoint, true);
    }
};

class QoreZSockConnect : public QoreZSock {
public:
    // creates the object
    DLLLOCAL QoreZSockConnect(QoreZContext& ctx, int type, const char* endpoint, ExceptionSink* xsink) : QoreZSock(ctx, type, xsink) {
        if (sock && endpoint && endpoint[0])
            attach(xsink, endpoint, false);
    }

    // creates the object
    DLLLOCAL QoreZSockConnect(QoreZContext& ctx, int type, const QoreString* id, const char* endpoint, ExceptionSink* xsink) : QoreZSock(ctx, type, xsink) {
        if (id && !id->empty())
            setIdentity(*id, xsink);
        if (sock && endpoint && endpoint[0])
            attach(xsink, endpoint, false);
    }
};

DLLLOCAL extern QoreClass* QC_ZSOCKET;

#endif // _QORE_ZMQ_QC_ZSOCKET_H
