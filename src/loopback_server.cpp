#include "ccppoauth2/loopback_server.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <future>
#include <optional>
#include <stdexcept>

#include "ccppoauth2.hpp"  // parse_query_params

namespace ccppoauth2 {

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
namespace ssl = net::ssl;
using tcp = net::ip::tcp;

struct LoopbackServer::Impl {
    net::io_context ioc;
    tcp::acceptor acceptor;
    std::unique_ptr<ssl::context> tls;  // null = plain HTTP
    LoopbackServerOptions options;

    explicit Impl(LoopbackServerOptions opts) : acceptor(ioc), options(std::move(opts)) {
        const auto ip = net::ip::make_address(options.bind_address);  // throws on a non-literal
        if (!ip.is_loopback()) {
            throw std::invalid_argument("LoopbackServer must bind to a loopback address, got: " +
                                        options.bind_address);
        }
        if (options.path.empty() || options.path.front() != '/') {
            throw std::invalid_argument("callback path must start with '/'");
        }
        if (options.tls_cert_file.empty() != options.tls_key_file.empty()) {
            throw std::invalid_argument("tls_cert_file and tls_key_file must be set together");
        }
        if (!options.tls_cert_file.empty()) {
            tls = std::make_unique<ssl::context>(ssl::context::tls_server);
            tls->set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 |
                             ssl::context::no_sslv3 | ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
            try {
                tls->use_certificate_chain_file(options.tls_cert_file);
                tls->use_private_key_file(options.tls_key_file, ssl::context::pem);
            } catch (const std::exception& e) {
                throw std::runtime_error("Failed to load TLS certificate/key (" + options.tls_cert_file + ", " +
                                         options.tls_key_file + "): " + e.what());
            }
        }

        tcp::endpoint endpoint(ip, options.port);
        acceptor.open(endpoint.protocol());
        // No reuse_address: on Windows it would let another process share (and steal from) our port.
        acceptor.bind(endpoint);
        acceptor.listen();
    }
};

namespace {

template <class Stream>
net::awaitable<void> respond(Stream& stream, http::status status, std::string body, const char* content_type) {
    http::response<http::string_body> res{status, 11};
    res.set(http::field::content_type, content_type);
    res.set(http::field::cache_control, "no-store");
    res.set("Referrer-Policy", "no-referrer");  // the URL carries the authorization code
    res.set(http::field::connection, "close");
    res.body() = std::move(body);
    res.prepare_payload();
    beast::error_code ec;
    co_await http::async_write(stream, res, net::redirect_error(net::use_awaitable, ec));
}

// Reads one request. Returns the callback parameters if it was the callback, nullopt otherwise.
template <class Stream>
net::awaitable<std::optional<LoopbackServer::Params>> handle(Stream& stream, const std::string& path,
                                                             const LoopbackServer::ResponseBuilder& response) {
    beast::get_lowest_layer(stream).expires_after(std::chrono::seconds(10));  // browsers open idle pre-connections

    beast::flat_buffer buffer;
    http::request_parser<http::string_body> parser;
    parser.header_limit(16 * 1024);
    parser.body_limit(8 * 1024);
    auto [ec, bytes] = co_await http::async_read(stream, buffer, parser, net::as_tuple(net::use_awaitable));
    (void)bytes;
    if (ec) co_return std::nullopt;
    const auto& req = parser.get();

    if (req.method() != http::verb::get) {
        co_await respond(stream, http::status::method_not_allowed, "Method not allowed", "text/plain");
        co_return std::nullopt;
    }

    const std::string target(req.target());
    const auto query_pos = target.find('?');
    if (target.substr(0, query_pos) != path) {
        co_await respond(stream, http::status::not_found, "Not found", "text/plain");
        co_return std::nullopt;
    }

    LoopbackServer::Params params;
    bool bad_query = false;  // co_await is not allowed inside a catch block
    try {
        if (query_pos != std::string::npos) params = parse_query_params(target.substr(query_pos + 1));
    } catch (const std::exception&) {
        bad_query = true;
    }
    if (bad_query) {
        co_await respond(stream, http::status::bad_request, "Bad request", "text/plain");
        co_return std::nullopt;
    }

    std::string html;
    try {
        html = response(params);
    } catch (const std::exception&) {
        html = "<!doctype html><p>Done.</p>";
    }
    co_await respond(stream, http::status::ok, std::move(html), "text/html; charset=utf-8");
    co_return params;
}

net::awaitable<LoopbackServer::Params> serve(tcp::acceptor& acceptor, ssl::context* tls, std::string path,
                                             LoopbackServer::ResponseBuilder response) {
    for (;;) {
        tcp::socket socket = co_await acceptor.async_accept(net::use_awaitable);
        std::optional<LoopbackServer::Params> result;

        if (tls) {
            beast::ssl_stream<beast::tcp_stream> stream(std::move(socket), *tls);
            beast::get_lowest_layer(stream).expires_after(std::chrono::seconds(10));
            auto [hs_ec] = co_await stream.async_handshake(ssl::stream_base::server, net::as_tuple(net::use_awaitable));
            if (hs_ec) continue;  // e.g. the browser rejected our certificate and hung up
            result = co_await handle(stream, path, response);
            beast::get_lowest_layer(stream).expires_after(std::chrono::seconds(5));
            auto [sd_ec] = co_await stream.async_shutdown(net::as_tuple(net::use_awaitable));
            (void)sd_ec;
        } else {
            beast::tcp_stream stream(std::move(socket));
            result = co_await handle(stream, path, response);
            beast::error_code ec;
            stream.socket().shutdown(tcp::socket::shutdown_send, ec);
        }

        if (result) co_return *result;
    }
}

}  // namespace

LoopbackServer::LoopbackServer(const LoopbackServerOptions& options) : impl_(std::make_unique<Impl>(options)) {}

LoopbackServer::LoopbackServer(const std::string& bind_address, std::uint16_t port, std::string path)
    : LoopbackServer([&] {
          LoopbackServerOptions o;
          o.bind_address = bind_address;
          o.port = port;
          o.path = std::move(path);
          return o;
      }()) {}

LoopbackServer::~LoopbackServer() = default;

std::uint16_t LoopbackServer::port() const { return impl_->acceptor.local_endpoint().port(); }

std::string LoopbackServer::redirect_uri() const {
    const auto& o = impl_->options;
    std::string host = o.redirect_host.empty() ? o.bind_address : o.redirect_host;
    if (host.find(':') != std::string::npos) host = "[" + host + "]";
    return std::string(impl_->tls ? "https://" : "http://") + host + ":" + std::to_string(port()) + o.path;
}

LoopbackServer::Params LoopbackServer::wait_for_callback(std::chrono::seconds timeout,
                                                         const std::string& response_html) {
    return wait_for_callback(timeout, [response_html](const Params&) { return response_html; });
}

LoopbackServer::Params LoopbackServer::wait_for_callback(std::chrono::seconds timeout, ResponseBuilder response) {
    auto future = net::co_spawn(
        impl_->ioc, serve(impl_->acceptor, impl_->tls.get(), impl_->options.path, std::move(response)), net::use_future);
    impl_->ioc.restart();  // run() returning on an empty queue leaves the context "stopped"
    impl_->ioc.run_for(timeout);
    if (future.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
        impl_->ioc.stop();
        throw std::runtime_error("Timed out waiting for the OAuth redirect");
    }
    return future.get();
}

}  // namespace ccppoauth2
