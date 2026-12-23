// The list options plugin_support.h reads out of config_json_utf8, checked without a game or a bootstrap.
// Standard C++ only; CI builds it with g++.
#include "stoker/plugin_support.h"

#include <cstdio>

using stoker::plugin::ListCount;
using stoker::plugin::ListString;
using stoker::plugin::OptionRead;

namespace
{
    int g_failures = 0;
    stoker_hook_host_v1 g_test{};
    char g_text[64];

    void Options(const char* json) { g_test.config_json_utf8 = json; }

    bool Count(const char* key, OptionRead expected, uint32_t entries = 0)
    {
        uint32_t count = 99;
        return ListCount(key, count) == expected && (expected == OptionRead::Invalid || count == entries);
    }

    bool Text(const char* key, uint32_t index, const char* field, const char* expected)
    {
        return ListString(key, index, field, g_text, sizeof g_text) == OptionRead::Present && !std::strcmp(g_text, expected);
    }

    OptionRead Read(const char* key, uint32_t index, const char* field, uint32_t capacity = sizeof g_text)
    {
        return ListString(key, index, field, g_text, capacity);
    }
}

#define CHECK(condition) \
    do { if (!(condition)) { std::printf("FAIL line %d: %s\n", __LINE__, #condition); ++g_failures; } } while (0)

int main()
{
    g_test.struct_size = sizeof g_test;
    g_test.abi_version = STOKER_HOOK_PLUGIN_ABI;
    CHECK(stoker::plugin::Accept(&g_test));
    CHECK(Count("rows", OptionRead::Missing));   // a host without options

    Options(R"( { "other" : [ { "rows" : "]}," } , -1.5e3 , true ] , "rows" : [ { "a" : "x.dll" , "b" : "y.dll" } , { "b":"z", "n":{"a":"deep"} } ] , "names":["one","two"], "none":[] } )");
    CHECK(Count("rows", OptionRead::Present, 2));
    CHECK(Count("other", OptionRead::Present, 3));
    CHECK(Count("none", OptionRead::Present, 0));
    CHECK(Count("absent", OptionRead::Missing));
    CHECK(Text("rows", 0, "a", "x.dll") && Text("rows", 0, "b", "y.dll") && Text("rows", 1, "b", "z"));
    CHECK(Read("rows", 1, "a") == OptionRead::Missing);   // not the nested group's
    CHECK(Read("rows", 2, "a") == OptionRead::Missing);
    CHECK(Read("none", 0, "a") == OptionRead::Missing);
    CHECK(Text("names", 1, nullptr, "two"));
    CHECK(Read("names", 0, "a") == OptionRead::Invalid);
    CHECK(Read("other", 1, nullptr) == OptionRead::Invalid);

    Options(R"({"rows":[{"\u0061":"a\u002Bb \u00e9 \u20AC \uD83D\uDE00 \"\\\/\t"}]})");
    CHECK(Text("rows", 0, "a", "a+b \xC3\xA9 \xE2\x82\xAC \xF0\x9F\x98\x80 \"\\/\t"));
    Options(R"({"rows":[{"nul":"a\u0000b","high":"\uD83D","low":"\uDE00","pair":"\uD83D\u0041","last":"ok"}]})");
    CHECK(Read("rows", 0, "nul") == OptionRead::Invalid && Read("rows", 0, "high") == OptionRead::Invalid);
    CHECK(Read("rows", 0, "low") == OptionRead::Invalid && Read("rows", 0, "pair") == OptionRead::Invalid);
    CHECK(Text("rows", 0, "last", "ok"));

    Options(R"({"rows":["abc",""]})");
    CHECK(Read("rows", 0, nullptr, 4) == OptionRead::Present && !std::strcmp(g_text, "abc"));
    CHECK(Read("rows", 0, nullptr, 3) == OptionRead::Invalid && Read("rows", 0, nullptr, 0) == OptionRead::Invalid);
    CHECK(Read("rows", 1, nullptr, 1) == OptionRead::Present && !g_text[0]);

    // Not a list, and every way a text can stop short: refused, and never read past its end.
    Options(R"({"rows":"text"})");
    CHECK(Count("rows", OptionRead::Invalid));
    Options("[]");
    CHECK(Count("rows", OptionRead::Invalid));
    const char whole[] = R"({"rows":[{"a":"\uD83D\uDE00"}]})";
    for (size_t length = 0; length < sizeof whole - 3; ++length)
    {
        char* cut = new char[length + 1];   // its own allocation, so a sanitizer sees an overrun
        std::memcpy(cut, whole, length);
        cut[length] = '\0';
        Options(cut);
        CHECK(Count("rows", OptionRead::Invalid));
        Read("rows", 0, "a");
        delete[] cut;
    }

    std::printf(g_failures ? "%d failed\n" : "PASS: list options\n", g_failures);
    return g_failures ? 1 : 0;
}
