#include "ccppoauth2/http_client.hpp"

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/ssl.hpp>

#include <openssl/err.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <thread>

#include "base64.hpp"
#include "ccppoauth2.hpp"
#include "system_roots.hpp"

namespace ccppoauth2 {

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
namespace ssl = net::ssl;
using tcp = net::ip::tcp;

//----------------------------------------------------------------------
// URL parsing
//----------------------------------------------------------------------

Url parse_url(std::string_view url) {
    Url out;
    const auto scheme_end = url.find("://");
    if (scheme_end == std::string_view::npos) {
        throw std::invalid_argument("URL has no scheme: " + std::string(url));
    }
    for (char c : url.substr(0, scheme_end)) {
        out.scheme.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (out.scheme != "http" && out.scheme != "https") {
        throw std::invalid_argument("Unsupported URL scheme: " + out.scheme);
    }

    auto rest = url.substr(scheme_end + 3);
    const auto path_start = rest.find_first_of("/?#");
    std::string_view authority = rest.substr(0, path_start);
    std::string_view tail = path_start == std::string_view::npos ? std::string_view{} : rest.substr(path_start);

    if (authority.find('@') != std::string_view::npos) {
        throw std::invalid_argument("Credentials in URLs are not supported");
    }

    std::string_view host = authority;
    std::string_view port;
    if (!authority.empty() && authority.front() == '[') {  // IPv6 literal
        const auto close = authority.find(']');
        if (close == std::string_view::npos) throw std::invalid_argument("Bad IPv6 literal in URL");
        host = authority.substr(1, close - 1);
        if (close + 1 < authority.size()) {
            if (authority[close + 1] != ':') throw std::invalid_argument("Bad authority in URL");
            port = authority.substr(close + 2);
        }
    } else if (const auto colon = authority.rfind(':'); colon != std::string_view::npos) {
        host = authority.substr(0, colon);
        port = authority.substr(colon + 1);
    }
    if (host.empty()) throw std::invalid_argument("URL has no host: " + std::string(url));

    out.host = std::string(host);
    out.port = port.empty() ? (out.is_https() ? "443" : "80") : std::string(port);

    // Drop any fragment; it is never sent to the server.
    if (const auto hash = tail.find('#'); hash != std::string_view::npos) tail = tail.substr(0, hash);
    if (tail.empty()) {
        out.target = "/";
    } else if (tail.front() == '?') {
        out.target = "/" + std::string(tail);
    } else {
        out.target = std::string(tail);
    }
    return out;
}

//----------------------------------------------------------------------
// Transport
//----------------------------------------------------------------------

namespace {

using Request = http::request<http::string_body>;
using Response = http::response<http::string_body>;

//----------------------------------------------------------------------
// Proxy selection
//----------------------------------------------------------------------

struct Proxy {
    Url url;
    std::string authorization;  // "Basic ..." or empty
};

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string env_value(const char* upper, const char* lower_name) {
    for (const char* name : {upper, lower_name}) {
        if (const char* v = std::getenv(name); v && *v) return v;
    }
    return {};
}

bool is_loopback_host(const std::string& host) {
    const std::string h = lower(host);
    return h == "localhost" || h == "::1" || h.rfind("127.", 0) == 0 ||
           (h.size() > 10 && h.compare(h.size() - 10, 10, ".localhost") == 0);
}

// NO_PROXY: comma separated host names, ".suffix" entries, or "*".
bool bypasses_proxy(const std::string& host) {
    const std::string list = env_value("NO_PROXY", "no_proxy");
    const std::string h = lower(host);
    std::size_t pos = 0;
    while (pos <= list.size()) {
        const auto comma = list.find(',', pos);
        std::string entry = lower(list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos));
        pos = comma == std::string::npos ? list.size() + 1 : comma + 1;
        entry.erase(std::remove_if(entry.begin(), entry.end(), [](unsigned char c) { return std::isspace(c); }), entry.end());
        if (entry.empty()) continue;
        if (entry == "*") return true;
        if (entry.front() == '.') entry.erase(0, 1);
        if (h == entry || (h.size() > entry.size() && h.compare(h.size() - entry.size(), entry.size(), entry) == 0 &&
                           h[h.size() - entry.size() - 1] == '.')) {
            return true;
        }
    }
    return false;
}

std::optional<Proxy> parse_proxy(std::string spec) {
    if (spec.find("://") == std::string::npos) spec = "http://" + spec;
    Proxy proxy;
    // parse_url() refuses credentials, so split them off first.
    const auto scheme_end = spec.find("://") + 3;
    const auto authority_end = spec.find_first_of("/?#", scheme_end);
    const std::string authority = spec.substr(scheme_end, authority_end == std::string::npos ? std::string::npos : authority_end - scheme_end);
    std::string stripped = spec;
    if (const auto at = authority.rfind('@'); at != std::string::npos) {
        const std::string userinfo = detail::url_decode(authority.substr(0, at));
        proxy.authorization = "Basic " + internal::base64_standard(userinfo);
        stripped = spec.substr(0, scheme_end) + authority.substr(at + 1);
    }
    proxy.url = parse_url(stripped);
    if (proxy.url.is_https()) throw std::invalid_argument("HTTPS proxies are not supported; use an http:// proxy URL");
    return proxy;
}

std::optional<Proxy> choose_proxy(const HttpClientOptions& options, const Url& target) {
    if (is_loopback_host(target.host)) return std::nullopt;
    if (!options.proxy.empty()) return parse_proxy(options.proxy);
    if (!options.use_environment_proxy || bypasses_proxy(target.host)) return std::nullopt;
    const std::string spec = target.is_https() ? env_value("HTTPS_PROXY", "https_proxy") : env_value("HTTP_PROXY", "http_proxy");
    if (spec.empty()) return std::nullopt;
    return parse_proxy(spec);
}

// Write the request and read the response on an already-connected stream.
template <class Stream>
net::awaitable<Response> exchange(Stream& stream, Request& req, std::chrono::seconds timeout) {
    beast::get_lowest_layer(stream).expires_after(timeout);
    co_await http::async_write(stream, req, net::use_awaitable);

    beast::flat_buffer buffer;
    Response res;
    beast::get_lowest_layer(stream).expires_after(timeout);
    co_await http::async_read(stream, buffer, res, net::use_awaitable);
    co_return res;
}

// Ask a proxy to open a tunnel to host:port (RFC 9110 9.3.6). The stream is then a raw pipe to the origin.
net::awaitable<void> open_tunnel(beast::tcp_stream& stream, const Url& url, const Proxy& proxy, std::chrono::seconds timeout) {
    const std::string authority = (url.host.find(':') != std::string::npos ? "[" + url.host + "]" : url.host) + ":" + url.port;
    http::request<http::empty_body> connect{http::verb::connect, authority, 11};
    connect.set(http::field::host, authority);
    if (!proxy.authorization.empty()) connect.set(http::field::proxy_authorization, proxy.authorization);

    stream.expires_after(timeout);
    co_await http::async_write(stream, connect, net::use_awaitable);

    beast::flat_buffer buffer;
    http::response_parser<http::empty_body> parser;
    parser.skip(true);  // a successful CONNECT answer has no body
    stream.expires_after(timeout);
    co_await http::async_read(stream, buffer, parser, net::use_awaitable);
    if (parser.get().result() != http::status::ok) {
        throw std::runtime_error("The proxy refused the tunnel to " + authority + " (HTTP " +
                                 std::to_string(parser.get().result_int()) + ")");
    }
}

net::awaitable<Response> perform(Url url, Request req, HttpClientOptions options, std::optional<Proxy> proxy) {
    auto executor = co_await net::this_coro::executor;

    tcp::resolver resolver(executor);
    const Url& first_hop = proxy ? proxy->url : url;
    const auto endpoints = co_await resolver.async_resolve(first_hop.host, first_hop.port, net::use_awaitable);

    if (!url.is_https()) {
        beast::tcp_stream stream(executor);
        stream.expires_after(options.timeout);
        co_await stream.async_connect(endpoints, net::use_awaitable);
        Response res = co_await exchange(stream, req, options.timeout);
        beast::error_code ec;
        stream.socket().shutdown(tcp::socket::shutdown_both, ec);
        co_return res;
    }

    ssl::context ctx(ssl::context::tls_client);
    ctx.set_options(ssl::context::default_workarounds | ssl::context::no_sslv2 | ssl::context::no_sslv3 |
                    ssl::context::no_tlsv1 | ssl::context::no_tlsv1_1);
    if (options.ca_file.empty()) {
        detail::load_system_trust_store(ctx.native_handle());
    } else {
        ctx.load_verify_file(options.ca_file);
    }
    ctx.set_verify_mode(ssl::verify_peer);

    beast::ssl_stream<beast::tcp_stream> stream(executor, ctx);
    // SNI + certificate host name check.
    if (!SSL_set_tlsext_host_name(stream.native_handle(), url.host.c_str())) {
        throw beast::system_error(beast::error_code(static_cast<int>(::ERR_get_error()), net::error::get_ssl_category()),
                                  "Failed to set SNI host name");
    }
    stream.set_verify_callback(ssl::host_name_verification(url.host));

    beast::get_lowest_layer(stream).expires_after(options.timeout);
    co_await beast::get_lowest_layer(stream).async_connect(endpoints, net::use_awaitable);
    if (proxy) co_await open_tunnel(beast::get_lowest_layer(stream), url, *proxy, options.timeout);
    beast::get_lowest_layer(stream).expires_after(options.timeout);
    co_await stream.async_handshake(ssl::stream_base::client, net::use_awaitable);

    Response res = co_await exchange(stream, req, options.timeout);

    // The response is already complete; a failed close_notify (often stream_truncated) is not an error.
    beast::get_lowest_layer(stream).expires_after(options.timeout);
    auto [ec] = co_await stream.async_shutdown(net::as_tuple(net::use_awaitable));
    (void)ec;
    co_return res;
}

}  // namespace

//----------------------------------------------------------------------
// HttpClient
//----------------------------------------------------------------------

namespace {

HttpResponse send(const HttpClientOptions& options, http::verb verb, const std::string& url_string,
                  std::string body, const Headers& headers) {
    const Url url = parse_url(url_string);

    Request req{verb, url.target, 11};
    // Omit the port from Host when it is the scheme default.
    const bool default_port = (url.is_https() && url.port == "443") || (!url.is_https() && url.port == "80");
    std::string host_header = url.host.find(':') != std::string::npos ? "[" + url.host + "]" : url.host;
    if (!default_port) host_header += ":" + url.port;
    req.set(http::field::host, host_header);
    req.set(http::field::user_agent, options.user_agent);
    req.set(http::field::accept, "application/json");
    req.set(http::field::connection, "close");
    for (const auto& [name, value] : headers) req.set(name, value);
    if (!body.empty() || verb == http::verb::post) {
        req.body() = std::move(body);
        req.prepare_payload();
    }

    const std::optional<Proxy> proxy = choose_proxy(options, url);
    if (proxy && !url.is_https()) {
        // Plain http through a proxy: the request line carries the full URL.
        req.target(url.scheme + "://" + host_header + url.target);
        if (!proxy->authorization.empty()) req.set(http::field::proxy_authorization, proxy->authorization);
    }

    net::io_context ioc;
    auto future = net::co_spawn(ioc, perform(url, std::move(req), options, proxy), net::use_future);
    ioc.run();
    Response res = future.get();  // rethrows transport errors

    HttpResponse out;
    out.status = static_cast<int>(res.result_int());
    for (const auto& field : res) out.headers[std::string(field.name_string())] = std::string(field.value());
    out.body = std::move(res.body());
    return out;
}

}  // namespace

HttpClient::HttpClient(HttpClientOptions options) : options_(std::move(options)) {}

HttpResponse HttpClient::get(const std::string& url, const Headers& headers) const {
    auto delay = options_.retry_backoff;
    for (int attempt = 0;; ++attempt) {
        const bool last = attempt >= options_.get_retries;
        try {
            HttpResponse res = send(options_, http::verb::get, url, {}, headers);
            if (last || (res.status != 502 && res.status != 503 && res.status != 504)) return res;
        } catch (const std::invalid_argument&) {
            throw;  // a bad URL or proxy setting will not get better
        } catch (const std::exception&) {
            if (last) throw;
        }
        std::this_thread::sleep_for(delay);
        delay *= 2;
    }
}

HttpResponse HttpClient::post(const std::string& url, std::string body, const Headers& headers) const {
    return send(options_, http::verb::post, url, std::move(body), headers);
}

HttpResponse HttpClient::post_form(const std::string& url, std::string encoded_body, Headers headers) const {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    return send(options_, http::verb::post, url, std::move(encoded_body), headers);
}

}  // namespace ccppoauth2
