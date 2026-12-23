// What Stoker's own hook plugins share: the ABI check, logging, options, and the `process` option.
//
// Header-only and inline on purpose. The SDK has no dependency bundles - a plugin is one DLL - so a
// shared static library would have to be linked into each anyway, and a header keeps each plugin's
// build the SDK's own one-source build (build/Build-HookPlugin.ps1). Nothing here crosses the plugin
// boundary: the ABI is still exactly stoker/hook_plugin.h.

#pragma once

#ifndef STOKER_HOOK_PLUGIN_BUILD
#define STOKER_HOOK_PLUGIN_BUILD
#endif
#include "stoker/hook_plugin.h"

#include <cstdint>
#include <cstring>

namespace stoker::plugin
{
    inline const stoker_hook_host_v1* g_host = nullptr;
    inline bool Accept(const stoker_hook_host_v1* host)
    {
        if (!host || host->abi_version != STOKER_HOOK_PLUGIN_ABI || host->struct_size < STOKER_HOOK_HOST_V1_MIN_SIZE) return false;
        g_host = host;
        return true;
    }

    enum class OptionRead { Present, Missing, Invalid };

    // Reading a list option out of the host's config_json_utf8, for which the ABI has no getter. No
    // allocation and no dependency: a cursor over text the host has already parsed once, which still
    // never runs past the terminating NUL. Each function returns the position after what it read, or
    // nullptr when that is not there.
    namespace json
    {
        inline const char* Space(const char* at)
        {
            while (*at == ' ' || *at == '\t' || *at == '\r' || *at == '\n') ++at;
            return at;
        }

        inline const char* Hex4(const char* at, uint32_t& value)
        {
            value = 0;
            for (int i = 0; i < 4; ++i, ++at)
            {
                const char c = *at;
                const int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
                if (digit < 0) return nullptr;
                value = value << 4 | static_cast<uint32_t>(digit);
            }
            return at;
        }

        /// The string that opens at `at`, unescaped into `output` as NUL-terminated UTF-8 when one is
        /// given. The escapes matter: the server writes '+', '&' and everything outside ASCII as \uXXXX.
        /// nullptr too when the text does not fit, holds a NUL, or is not valid Unicode.
        inline const char* String(const char* at, char* output = nullptr, uint32_t capacity = 0)
        {
            if (*at != '"') return nullptr;
            uint32_t used = 0;
            bool usable = true;
            const auto put = [&](uint32_t byte)
            {
                if (!output) return;
                if (used + 1 < capacity) output[used++] = static_cast<char>(byte);
                else usable = false;
            };
            for (++at; *at != '"';)
            {
                if (!*at) return nullptr;
                char c = *at++;
                if (c != '\\') { put(static_cast<unsigned char>(c)); continue; }
                c = *at;
                if (!c) return nullptr;
                ++at;
                if (c != 'u')
                {
                    put(static_cast<unsigned char>(c == 'n' ? '\n' : c == 't' ? '\t' : c == 'r' ? '\r' : c == 'b' ? '\b' : c == 'f' ? '\f' : c));
                    continue;
                }
                uint32_t code = 0;
                if (!(at = Hex4(at, code))) return nullptr;
                if (code >= 0xD800 && code <= 0xDBFF && at[0] == '\\' && at[1] == 'u')
                {
                    uint32_t low = 0;
                    const char* after = Hex4(at + 2, low);
                    if (!after) return nullptr;
                    if (low >= 0xDC00 && low <= 0xDFFF) { code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00); at = after; }
                }
                if (code == 0 || (code >= 0xD800 && code <= 0xDFFF)) usable = false;
                else if (code < 0x80) put(code);
                else
                {
                    if (code < 0x800) put(0xC0 | code >> 6);
                    else
                    {
                        if (code < 0x10000) put(0xE0 | code >> 12);
                        else { put(0xF0 | code >> 18); put(0x80 | (code >> 12 & 0x3F)); }
                        put(0x80 | (code >> 6 & 0x3F));
                    }
                    put(0x80 | (code & 0x3F));
                }
            }
            if (output)
            {
                if (!usable || used >= capacity) return nullptr;
                output[used] = '\0';
            }
            return at + 1;
        }

        inline const char* Value(const char* at)
        {
            if (*at == '"') return String(at);
            if (*at != '{' && *at != '[')
            {
                const char* end = at;
                while (*end && !std::strchr(",]} \t\r\n", *end)) ++end;
                return end == at ? nullptr : end;
            }
            for (int depth = 0; *at;)
            {
                if (*at == '"')
                {
                    if (!(at = String(at))) return nullptr;
                    continue;
                }
                if (*at == '{' || *at == '[') ++depth;
                else if ((*at == '}' || *at == ']') && --depth == 0) return at + 1;
                ++at;
            }
            return nullptr;
        }

        /// The value of the object's member `key`, into `value`.
        inline OptionRead Member(const char* object, const char* key, const char*& value)
        {
            if (*object != '{') return OptionRead::Invalid;
            const char* at = Space(object + 1);
            if (*at == '}') return OptionRead::Missing;
            for (;;)
            {
                char name[128];
                const bool named = String(at, name, sizeof name) != nullptr && !std::strcmp(name, key);
                if (!(at = String(at))) return OptionRead::Invalid;
                at = Space(at);
                if (*at != ':') return OptionRead::Invalid;
                at = Space(at + 1);
                if (named) { value = at; return OptionRead::Present; }
                if (!(at = Value(at))) return OptionRead::Invalid;
                at = Space(at);
                if (*at == '}') return OptionRead::Missing;
                if (*at != ',') return OptionRead::Invalid;
                at = Space(at + 1);
            }
        }

        /// The list option `key`: its entry `index` into `entry`, or with no `entry` only how many
        /// entries it has.
        inline OptionRead List(const char* key, uint32_t index, const char** entry, uint32_t& count)
        {
            count = 0;
            if (!g_host || !g_host->config_json_utf8) return OptionRead::Missing;
            const char* at = nullptr;
            const OptionRead read = Member(Space(g_host->config_json_utf8), key, at);
            if (read != OptionRead::Present) return read;
            if (*at != '[') return OptionRead::Invalid;
            at = Space(at + 1);
            if (*at == ']') return entry ? OptionRead::Missing : OptionRead::Present;
            for (;;)
            {
                if (entry && count == index) { *entry = at; return OptionRead::Present; }
                if (!(at = Value(at))) return OptionRead::Invalid;
                ++count;
                at = Space(at);
                if (*at == ']') return entry ? OptionRead::Missing : OptionRead::Present;
                if (*at != ',') return OptionRead::Invalid;
                at = Space(at + 1);
            }
        }
    }

    /// How many entries the list option `key` has. Missing, with a count of 0, when it is not given.
    inline OptionRead ListCount(const char* key, uint32_t& count)
    {
        return json::List(key, 0, nullptr, count);
    }

    /// A string out of the list option `key`: entry `index` itself, or with `field` that option of an
    /// entry that is a group. Missing when there is no such entry or it does not give the field;
    /// Invalid when it is not a string or does not fit. `output` is only meaningful when Present.
    inline OptionRead ListString(const char* key, uint32_t index, const char* field, char* output, uint32_t capacity)
    {
        const char* value = nullptr;
        uint32_t count = 0;
        OptionRead read = json::List(key, index, &value, count);
        if (read == OptionRead::Present && field) read = json::Member(value, field, value);
        if (read != OptionRead::Present) return read;
        return json::String(value, output, capacity) ? OptionRead::Present : OptionRead::Invalid;
    }
}

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace stoker::plugin
{
    /// printf-style into the owner bootstrap's log. Safe on any thread, as the host's log is; a
    /// line longer than 1 KiB is cut rather than allocated for.
    inline void Log(const char* format, ...) noexcept
    {
        if (!g_host) return;
        char line[1024];
        va_list arguments;
        va_start(arguments, format);
        std::vsnprintf(line, sizeof line, format, arguments);
        va_end(arguments);
        g_host->log(g_host->user, line);
    }

    /// A top-level string option into `output`. Missing leaves `output` as it was, so a caller that
    /// filled it with a default keeps that default.
    inline OptionRead Option(const char* key, char* output, uint32_t capacity)
    {
        char value[1024];
        const int result = g_host->config_string(g_host->user, key, value, sizeof value);
        if (result == STOKER_HOOK_NOT_FOUND) return OptionRead::Missing;
        if (result != STOKER_HOOK_OK || std::strlen(value) + 1 > capacity) return OptionRead::Invalid;
        std::memcpy(output, value, std::strlen(value) + 1);
        return OptionRead::Present;
    }

    /// A bare file name: not empty, no directory, no drive, not `.` or `..`. Options that name a
    /// file are resolved against a folder the plugin chooses, never against one the options choose.
    inline bool PlainFileName(const char* name)
    {
        return name[0] && !std::strpbrk(name, "\\/:") && std::strcmp(name, ".") && std::strcmp(name, "..");
    }

    inline bool Wide(const char* utf8, wchar_t* output, int capacity)
    {
        return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, output, capacity) > 0;
    }

    inline const wchar_t* FileName(const wchar_t* path)
    {
        const wchar_t* name = path;
        for (const wchar_t* c = path; *c; ++c)
            if (*c == L'\\' || *c == L'/') name = c + 1;
        return name;
    }

    /// Whether `path` ends in the file name `name`, case-insensitively as Windows compares them.
    inline bool NamesFile(const wchar_t* path, const wchar_t* name)
    {
        return CompareStringOrdinal(FileName(path), -1, name, -1, TRUE) == CSTR_EQUAL;
    }

    /// The `process` option every Stoker plugin honours: the file name of the one executable the
    /// plugin acts in. Install delivers each selection to its applicable bootstrap sites, and a
    /// recipe pairs plugins that belong in different processes - the store launcher and the game it
    /// starts - so without this each would also run in the other. Absent means every process.
    ///
    /// Returns false only for an invalid option; `matches` says whether this process is the one.
    inline bool ForThisProcess(bool& matches)
    {
        char process[MAX_PATH] = "";
        const OptionRead read = Option("process", process, sizeof process);
        if (read == OptionRead::Invalid || (read == OptionRead::Present && !PlainFileName(process))) return false;
        if (read == OptionRead::Missing) { matches = true; return true; }

        wchar_t wanted[MAX_PATH], self[MAX_PATH * 2];
        const DWORD length = GetModuleFileNameW(nullptr, self, MAX_PATH * 2);
        if (!Wide(process, wanted, MAX_PATH) || length == 0 || length >= MAX_PATH * 2) return false;
        matches = NamesFile(self, wanted);
        if (!matches) Log("not %s; nothing to do in this process", process);
        return true;
    }
}
#endif
