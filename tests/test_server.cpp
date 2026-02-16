#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "httplib.h"
#include "json.hpp"

using json = nlohmann::json;

TEST_CASE("JWKS endpoint returns JSON keys array") {
    httplib::Client cli("http://localhost:8080");
    auto res = cli.Get("/.well-known/jwks.json");
    REQUIRE(res);
    CHECK(res->status == 200);

    auto j = json::parse(res->body);
    REQUIRE(j.contains("keys"));
    CHECK(j["keys"].is_array());
    CHECK(j["keys"].size() == 1); // expired key should not be served
}

TEST_CASE("/auth returns token on POST") {
    httplib::Client cli("http://localhost:8080");
    auto res = cli.Post("/auth", "", "application/json");
    REQUIRE(res);
    CHECK(res->status == 200);

    auto j = json::parse(res->body);
    REQUIRE(j.contains("token"));
    CHECK(j["token"].is_string());
}
