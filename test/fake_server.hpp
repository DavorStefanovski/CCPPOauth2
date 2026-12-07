// A scriptable HTTP server on 127.0.0.1 for tests. Every request is recorded and answered by a handler.
#pragma once

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <atomic>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "ccppoauth2.hpp"

namespace fake {

namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;

struct Reply {
    http::status status = http::status::ok;
    std::string body;
    std::string content_type = "application/json";
    std::map<std::string, std::string> headers;
};

struct Seen {
    std::string method;
    std::string target;
    std::string body;
    std::map<std::string, std::string> headers;

    std::map<std::string, std::string> form() const { return ccppoauth2::parse_query_params(body); }

    std::string header(const std::string& name) const {
        for (const auto& [k, v] : headers) {
            if (k.size() != name.size()) continue;
            bool same = true;
            for (std::size_t i = 0; i < k.size(); ++i) same = same && std::tolower(static_cast<unsigned char>(k[i])) == std::tolower(static_cast<unsigned char>(name[i]));
            if (same) return v;
        }
        return {};
    }
};

class Server {
public:
    using Handler = std::function<Reply(const Seen&)>;

    explicit Server(Handler handler)
        : acceptor_(ioc_, tcp::endpoint(net::ip::make_address("127.0.0.1"), 0)), handler_(std::move(handler)) {
        thread_ = std::thread([this] { serve(); });
    }
    ~Server() {
        stop_ = true;
        beast::error_code ec;
        acceptor_.close(ec);  // unblocks accept()
        if (thread_.joinable()) thread_.join();
    }
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    std::string url(const std::string& path = "") const {
        return "http://127.0.0.1:" + std::to_string(acceptor_.local_endpoint().port()) + path;
    }
    std::vector<Seen> requests() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return seen_;
    }
    std::size_t count() const { return requests().size(); }

private:
    void serve() {
        while (!stop_) {
            tcp::socket socket(ioc_);
            beast::error_code ec;
            acceptor_.accept(socket, ec);
            if (ec) break;
            try {
                beast::flat_buffer buffer;
                http::request<http::string_body> req;
                http::read(socket, buffer, req);

                Seen seen;
                seen.method = std::string(req.method_string());
                seen.target = std::string(req.target());
                seen.body = req.body();
                for (const auto& f : req) seen.headers[std::string(f.name_string())] = std::string(f.value());
                {
                    std::lock_guard<std::mutex> lock(mutex_);
                    seen_.push_back(seen);
                }

                const Reply reply = handler_(seen);
                http::response<http::string_body> res{reply.status, req.version()};
                res.set(http::field::content_type, reply.content_type);
                for (const auto& [k, v] : reply.headers) res.set(k, v);
                res.set(http::field::connection, "close");
                res.body() = reply.body;
                res.prepare_payload();
                http::write(socket, res);
                socket.shutdown(tcp::socket::shutdown_send, ec);
            } catch (...) {
                // a client that hangs up early is not a test failure
            }
        }
    }

    net::io_context ioc_;
    tcp::acceptor acceptor_;
    Handler handler_;
    mutable std::mutex mutex_;
    std::vector<Seen> seen_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

}  // namespace fake
