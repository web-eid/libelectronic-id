// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

#include "pcsc-cpp/pcsc-cpp.hpp"

#include "Context.hpp"

#include <memory>
#include <span>

#ifdef __APPLE__
#include <chrono>
#include <semaphore>
#endif

namespace pcsc_cpp
{

static std::vector<Reader> makeReaders(const ContextPtr& ctx,
                                       std::span<const SCARD_READERSTATE> states)
{
    std::vector<Reader> readers;
    readers.reserve(states.size());
    for (const auto& state : states) {
        readers.emplace_back(ctx, state.szReader,
                             byte_vector(state.rgbAtr, state.rgbAtr + state.cbAtr),
                             bool(state.dwEventState & SCARD_STATE_PRESENT));
    }
    return readers;
}

struct ReaderMonitor::Impl
{
    ContextPtr context = std::make_shared<Context>();
    string_t names;
    std::vector<SCARD_READERSTATE> states;
#ifdef __APPLE__
    std::counting_semaphore<> cancelled {0};
#endif
    string_t currentNames;

    bool readersChanged()
    {
        // The snapshot's szReader pointers refer to names until the next refresh.
        context->listReaders(currentNames);
        return currentNames != names;
    }
};

ReaderMonitor::ReaderMonitor() = default;
ReaderMonitor::~ReaderMonitor() noexcept = default;

std::vector<Reader> ReaderMonitor::readers()
try {
    if (!impl)
        impl = std::make_unique<Impl>();

    impl->context->listReaders(impl->names);
    impl->context->getReaderStates(impl->names, impl->states, true);
    for (auto& state : impl->states) {
        state.dwCurrentState = state.dwEventState & ~SCARD_STATE_CHANGED;
    }

    std::span<const SCARD_READERSTATE> states = impl->states;
#ifndef __APPLE__
    // The PnP notification reader is only used for waiting.
    states = states.subspan(1);
#endif
    return makeReaders(impl->context, states);
} catch (const ScardError&) {
    impl.reset();
    throw;
}

void ReaderMonitor::waitForChange(std::stop_token stop)
try {
    if (stop.stop_requested())
        return;
    if (!impl)
        readers();

#ifndef __APPLE__
    // The PnP snapshot may already include a change since the readers were listed.
    if (impl->readersChanged())
        return;
#endif
    std::stop_callback cancelWait(stop, [this] {
#ifdef __APPLE__
        if (impl->states.empty()) {
            impl->cancelled.release();
            return;
        }
#endif
        SCardCancel(impl->context->handle());
    });
    constexpr DWORD timeoutMs = 1000;
    while (!stop.stop_requested()) {
#ifdef __APPLE__
        // Without a PnP reader there is nothing for SCardGetStatusChange to wait on.
        if (impl->states.empty()) {
            if (impl->cancelled.try_acquire_for(std::chrono::milliseconds(timeoutMs))
                || impl->readersChanged())
                return;
            continue;
        }
#endif
        const LONG result = SCardGetStatusChange(impl->context->handle(), timeoutMs,
                                                 impl->states.data(), DWORD(impl->states.size()));
        switch (result) {
        case LONG(SCARD_E_TIMEOUT):
#ifdef __APPLE__
            // Apple PC/SC has no PnP reader. Check for newly attached readers on timeout.
            if (impl->readersChanged())
                return;
#endif
            continue;
        case SCARD_S_SUCCESS:
        case LONG(SCARD_E_CANCELLED):
            return;
        default:
            throw ScardError("SCardGetStatusChange failed: " + int2hexstr(result));
        }
    }
} catch (const ScardError&) {
    impl.reset();
    throw;
}

std::vector<Reader> listReaders()
{
    auto ctx = std::make_shared<Context>();
    try {
        string_t names;
        std::vector<SCARD_READERSTATE> states;
        ctx->listReaders(names);
        ctx->getReaderStates(names, states);
        return makeReaders(ctx, states);
    } catch (const ScardNoReadersError& /* e */) {
        return {};
    }
}

} // namespace pcsc_cpp
