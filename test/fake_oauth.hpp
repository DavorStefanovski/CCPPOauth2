// Test doubles shared by the flow tests: a one-request fake token endpoint and a fake browser.
#pragma once

#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <future>
#include <thread>

#include "ccppoauth2/pkce_flow.hpp"

using namespace ccppoauth2;
namespace beast = boost::beast;
namespace http = beast::http;
namespace net = boost::asio;
using tcp = net::ip::tcp;

namespace {

// A one-request fake token endpoint on 127.0.0.1. Records the form the client posted.
class FakeTokenServer {
public:
    FakeTokenServer(http::status status, std::string json)
        : acceptor_(ioc_, tcp::endpoint(net::ip::make_address("127.0.0.1"), 0)) {
        form_ = promise_.get_future();
        thread_ = std::thread([this, status, json = std::move(json)] {
            try {
                tcp::socket socket(ioc_);
                acceptor_.accept(socket);
                beast::flat_buffer buffer;
                http::request<http::string_body> req;
                http::read(socket, buffer, req);
                promise_.set_value(parse_query_params(req.body()));

                http::response<http::string_body> res{status, req.version()};
                res.set(http::field::content_type, "application/json");
                res.body() = json;
                res.prepare_payload();
                http::write(socket, res);
                beast::error_code ec;
                socket.shutdown(tcp::socket::shutdown_send, ec);
            } catch (...) {
                try { promise_.set_exception(std::current_exception()); } catch (...) {}
            }
        });
    }
    ~FakeTokenServer() {
        acceptor_.close();  // unblocks accept() if the client never connected
        if (thread_.joinable()) thread_.join();
    }

    std::string url() const {
        return "http://127.0.0.1:" + std::to_string(acceptor_.local_endpoint().port()) + "/token";
    }
    std::map<std::string, std::string> posted_form() { return form_.get(); }

private:
    net::io_context ioc_;
    tcp::acceptor acceptor_;
    std::promise<std::map<std::string, std::string>> promise_;
    std::future<std::map<std::string, std::string>> form_;
    std::thread thread_;
};

// Plays the user's browser: after "login", follow the redirect with the given parameters.
struct FakeBrowser {
    std::string auth_url;
    std::map<std::string, std::string> auth_params;
    std::thread thread;

    BrowserLauncher launcher(std::function<std::string(const std::map<std::string, std::string>&)> make_query) {
        return [this, make_query](const std::string& url) {
            auth_url = url;
            auth_params = parse_query_params(url.substr(url.find('?') + 1));
            const std::string target = auth_params.at("redirect_uri") + "?" + make_query(auth_params);
            thread = std::thread([target] {
                try { HttpClient().get(target); } catch (...) {}
            });
        };
    }
    ~FakeBrowser() { if (thread.joinable()) thread.join(); }
};

PkceFlowOptions make_options(const std::string& token_url) {
    PkceFlowOptions o;
    o.config.client_id = "client-123";
    o.config.authorization_endpoint = "https://auth.example.test/authorize";
    o.config.token_endpoint = token_url;
    o.config.default_scopes = {"openid", "email"};
    o.login_timeout = std::chrono::seconds(10);
    return o;
}

}  // namespace
