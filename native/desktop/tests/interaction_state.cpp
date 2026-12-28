// Build this target without the Windows SDK to exercise the same code as
// WinUI. Actual controls, callback scheduling and the engine need Windows.
#include "../windows/interaction_state.h"

#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using namespace desktop;
void require(bool condition, const char *what) {
    if (!condition)
        throw std::runtime_error(what);
}

void providerSelection() {
    ProviderView view;
    auto a = view.begin(L"A");
    require(!view.canSubmit(a, L"A"), "pending initial read");
    view.loaded(a, L"08:15:01");
    require(view.canSubmit(a, L"A"), "current A");
    require(!view.canSubmit(a, L"B"), "same name on B");
    view.awaitSelection();
    require(!view.accepts(a, L"A") && !view.canSubmit(a, L"A"), "selection refresh pending");
    view.rejected();
    require(view.lastSuccess == L"08:15:01" && !view.canSubmit(a, L"A"), "selection read failed");
    auto pending = view.begin(L"A");
    require(!view.canSubmit(a, L"A"), "old action while refreshing");
    view.rejected();
    require(view.failed && view.lastSuccess == L"08:15:01", "keep last good same-profile result");
    require(!view.canSubmit(pending, L"A"), "stale list is read-only");
    auto retry = view.begin(L"A");
    view.loaded(retry, L"08:15:02");
    require(view.canSubmit(retry, L"A") && !view.failed, "retry publishes a new result");
    auto b = view.begin(L"B");
    require(view.lastSuccess.empty() && !view.accepts(retry, L"B"), "invalidate A on switch");
    view.loaded(b, L"08:15:03");
    require(view.canSubmit(b, L"B") && !view.canSubmit(a, L"B"), "current B only");
    auto back = view.begin(L"A");
    require(!view.accepts(a, L"A") && !view.accepts(b, L"A"), "late A/B after A-B-A");
    view.clear();
    require(!view.accepts(back, L"A"), "profile cleared");
}

void requestOrder() {
    RequestGeneration reads;
    auto first = reads.begin();
    auto second = reads.begin();
    require(!reads.accepts(first) && reads.accepts(second), "ignore superseded replies");
    reads.invalidate();
    require(!reads.accepts(second), "dismissal, page change or cancellation");
    auto after = reads.begin();
    require(!reads.accepts(second) && reads.accepts(after), "reopen");
    require(streamAction(false, false) == StreamAction::Retry, "initial read failed");
    require(streamAction(false, true) == StreamAction::Pause, "healthy stream");
    require(streamAction(true, false) == StreamAction::Resume, "user paused");
}

void routeChanges() {
    require(shouldDisconnect(true, true, false, true, true), "confirmed switch even if save failed");
    require(!shouldDisconnect(false, true, false, true, true), "reselection");
    require(!shouldDisconnect(true, false, false, true, true), "preference disabled");
    require(!shouldDisconnect(true, true, true, true, true), "paused while awaiting reply");
    require(!shouldDisconnect(true, true, false, false, true), "stream replaced");
    require(!shouldDisconnect(true, true, false, true, false), "empty table");
}

void memberRanges() {
    for (auto body : {
        LR"({"outbounds":[{"tag":"route","type":"direct"}],"route":{"final":"route"}})",
        LR"({"outbounds":[{"route":"nested","tag":"quote \" } [ {"}],"route" :{}})",
        LR"({"route":{},"outbounds":[{"tag":"route"}]})",
        LR"({"outbounds":[{"tag":"路由 🎯"}],"route":{"final":"路由 🎯"}})"
    }) {
        std::wstring_view text(body);
        for (auto key : {L"route", L"outbounds"}) {
            auto range = rootMemberRange(text, key);
            require(range.has_value(), "root key not found");
            auto selected = text.substr(range->first, range->second);
            require(selected == L"\"" + std::wstring(key) + L"\":" ||
                    selected == L"\"" + std::wstring(key) + L"\" :", "incorrect key selection");
            require(range->first == 1 || (range->first > 0 && text[range->first - 1] == L','), "nested key");
        }
    }
    require(!rootMemberRange(LR"({"outbounds":[{"route":1,"tag":"route"}]})", L"route"),
            "missing root field");
}
} // namespace

int main(int argc, char **argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--route-policy") {
        // Export all inputs of the shipping UI predicate for the native
        // command tests, including changes between submission and callback.
        for (unsigned mask = 0; mask != 32; ++mask)
            std::cout << (desktop::shouldDisconnect((mask & 1) != 0, (mask & 2) != 0,
                                                     (mask & 4) != 0, (mask & 8) != 0,
                                                     (mask & 16) != 0) ? '1' : '0');
        std::cout << '\n';
        return 0;
    }
    require(argc == 1, "unknown validation argument");
    providerSelection();
    requestOrder();
    routeChanges();
    memberRanges();
    std::cout << "Passed provider selection, request order, streams, route changes and JSON selection\n";
}
