// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

#include "Context.hpp"

namespace pcsc_cpp
{

void Context::listReaders(string_t& names) const
try {
    DWORD length = 0;
    SCard(ListReaders, handle(), nullptr, nullptr, &length);
    // Length is in characters, including the terminating double null.
    names.resize(length);
    SCard(ListReaders, handle(), nullptr, names.data(), &length);
    names.resize(length);
} catch (const ScardNoReadersError&) {
    names.clear();
}

void Context::getReaderStates(const string_t& names, std::vector<SCARD_READERSTATE>& states,
                              bool monitor) const
{
    states.clear();
    if (states.capacity() == 0)
        states.reserve(std::count(names.begin(), names.end(), string_t::value_type {}));

    if (monitor) {
#ifdef _WIN32
        states.emplace_back().szReader = L"\\\\?PnP?\\Notification";
#elif !defined(__APPLE__)
        states.emplace_back().szReader = "\\\\?PnP?\\Notification";
#endif
    }

    for (const auto* name = names.c_str(); *name; name += string_t::traits_type::length(name) + 1) {
        states.emplace_back().szReader = name;
    }

    if (monitor && names.empty() && !states.empty()) {
        // A PnP-only snapshot can return its event counter with SCARD_E_TIMEOUT.
        const LONG result = SCardGetStatusChange(handle(), 0, states.data(), 1);
        if (result != SCARD_S_SUCCESS && result != LONG(SCARD_E_TIMEOUT))
            throw ScardError("SCardGetStatusChange failed: " + int2hexstr(result));
    } else if (!states.empty()) {
        SCard(GetStatusChange, handle(), 0U, states.data(), DWORD(states.size()));
    }
}

} // namespace pcsc_cpp
