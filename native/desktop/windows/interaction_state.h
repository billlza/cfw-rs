#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace desktop {

// All transitions run on the UI thread. A new read supersedes both success
// and failure of the previous read, even after returning to the same page.
class RequestGeneration {
    std::uint64_t current{};

  public:
    std::uint64_t begin() { return ++current; }
    void invalidate() { ++current; }
    bool accepts(std::uint64_t request) const { return request == current; }
};

struct ProviderView {
    RequestGeneration reads;
    std::wstring profile;
    std::wstring lastSuccess;
    std::uint64_t displayed{};
    bool loading{}, failed{};

    void clear() {
        reads.invalidate();
        profile.clear();
        lastSuccess.clear();
        displayed = 0;
        loading = failed = false;
    }
    void awaitSelection() {
        reads.invalidate();
        loading = true;
    }
    std::uint64_t begin(std::wstring const &id) {
        if (profile != id)
            clear();
        loading = true;
        profile = id;
        return reads.begin();
    }
    bool accepts(std::uint64_t request, std::wstring const &active) const {
        return !profile.empty() && profile == active && reads.accepts(request);
    }
    bool canSubmit(std::uint64_t request, std::wstring const &active) const {
        return !loading && !failed && !lastSuccess.empty() && accepts(request, active);
    }
    void loaded(std::uint64_t request, std::wstring time) {
        displayed = request;
        lastSuccess = std::move(time);
        loading = failed = false;
    }
    void rejected() {
        loading = false;
        failed = true;
    }
};

enum class StreamAction { Pause, Resume, Retry };
inline StreamAction streamAction(bool paused, bool hasBinding) {
    if (paused)
        return StreamAction::Resume;
    return hasBinding ? StreamAction::Pause : StreamAction::Retry;
}

inline bool shouldDisconnect(bool changed, bool enabled, bool paused, bool originalStream,
                             bool hasConnections) {
    return changed && enabled && !paused && originalStream && hasConnections;
}

// The input is the validated JSON text from Rust. Locate a root member in
// the original UTF-16 string; a reserialized JSON object has different offsets.
inline std::optional<std::pair<std::size_t, std::size_t>>
rootMemberRange(std::wstring_view text, std::wstring_view key) {
    std::size_t depth = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == L'{' || text[i] == L'[') {
            ++depth;
        } else if (text[i] == L'}' || text[i] == L']') {
            if (!depth)
                return std::nullopt;
            --depth;
        } else if (text[i] == L'"') {
            const auto start = i++;
            while (i < text.size() && text[i] != L'"') {
                if (text[i] == L'\\')
                    ++i;
                ++i;
            }
            if (i >= text.size())
                return std::nullopt;
            if (depth == 1 && text.substr(start + 1, i - start - 1) == key) {
                auto colon = text.find_first_not_of(L" \r\n\t", i + 1);
                if (colon != text.npos && text[colon] == L':')
                    return std::pair{start, colon - start + 1};
            }
        }
    }
    return std::nullopt;
}
} // namespace desktop
