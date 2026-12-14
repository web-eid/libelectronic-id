// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

#include "pcsc-cpp/pcsc-cpp.hpp"

#include "pcsc-mock/pcsc-mock.hpp"
#include "pcsc-cpp/comp_winscard.hpp"

#include <gtest/gtest.h>

TEST(pcsc_cpp_test, listReadersSuccess)
{
    using namespace pcsc_cpp;

    auto readers = listReaders();
    EXPECT_EQ(readers.size(), 1U);
#ifdef _WIN32
    EXPECT_EQ(readers[0].name, L"PcscMock-reader");
#else
    EXPECT_EQ(readers[0].name, "PcscMock-reader");
#endif
    EXPECT_EQ(readers[0].isCardPresent, true);
}

TEST(pcsc_cpp_test, listReadersNoReaders)
{
    using namespace pcsc_cpp;

    PcscMock::addReturnValueForScardFunctionCall("SCardListReaders", SCARD_E_NO_READERS_AVAILABLE);

    auto readers = listReaders();
    EXPECT_EQ(readers.size(), 0U);

    PcscMock::reset();
}

TEST(pcsc_cpp_test, listReadersNoService)
{
    using namespace pcsc_cpp;

    PcscMock::addReturnValueForScardFunctionCall("SCardEstablishContext", SCARD_E_NO_SERVICE);

    EXPECT_THROW({ listReaders(); }, ScardServiceNotRunningError);

    PcscMock::reset();
}

TEST(pcsc_cpp_test, readerMonitorRefreshesSnapshotAndReusesContext)
{
    PcscMock::reset();
    pcsc_cpp::ReaderMonitor monitor;
    EXPECT_FALSE(PcscMock::wasScardFunctionCalled("SCardEstablishContext"));
    const auto first = monitor.readers();
    ASSERT_EQ(first.size(), 1U);
    PcscMock::reset();
    monitor.waitForChange({});
    PcscMock::setAtr({0x3B, 0x00});
    const auto next = monitor.readers();
    PcscMock::reset();
    ASSERT_EQ(next.size(), 1U);
    EXPECT_EQ(first.front().cardAtr, PcscMock::DEFAULT_CARD_ATR);
    EXPECT_EQ(first.front().ctx, next.front().ctx);
    EXPECT_EQ(next.front().cardAtr, (pcsc_cpp::byte_vector {0x3B, 0x00}));
}

TEST(pcsc_cpp_test, readerMonitorRecoversFromMissingService)
{
    PcscMock::addReturnValueForScardFunctionCall("SCardEstablishContext", SCARD_E_NO_SERVICE);
    pcsc_cpp::ReaderMonitor monitor;
    EXPECT_THROW(monitor.readers(), pcsc_cpp::ScardServiceNotRunningError);
    PcscMock::reset();
    EXPECT_EQ(monitor.readers().size(), 1U);
}

TEST(pcsc_cpp_test, readerMonitorRecoversFromSnapshotFailure)
{
    pcsc_cpp::ReaderMonitor monitor;
    const auto first = monitor.readers();
    PcscMock::addReturnValueForScardFunctionCall("SCardListReaders", SCARD_E_NO_SERVICE);
    EXPECT_THROW(monitor.readers(), pcsc_cpp::ScardServiceNotRunningError);
    PcscMock::reset();
    const auto next = monitor.readers();
    ASSERT_EQ(first.size(), 1U);
    ASSERT_EQ(next.size(), 1U);
    EXPECT_NE(first.front().ctx, next.front().ctx);
}

TEST(pcsc_cpp_test, readerMonitorWait)
{
    pcsc_cpp::ReaderMonitor monitor;
    monitor.readers();
    PcscMock::addReturnValueForScardFunctionCall("SCardGetStatusChange", SCARD_E_CANCELLED);
    monitor.waitForChange({});
    PcscMock::addReturnValueForScardFunctionCall("SCardGetStatusChange", SCARD_E_NO_SERVICE);
    EXPECT_THROW(monitor.waitForChange({}), pcsc_cpp::ScardError);
    PcscMock::reset();
    monitor.waitForChange({});
    EXPECT_TRUE(PcscMock::wasScardFunctionCalled("SCardEstablishContext"));
}

TEST(pcsc_cpp_test, readerMonitorBlockingWait)
{
    pcsc_cpp::ReaderMonitor monitor;
    monitor.readers();
    PcscMock::reset();
    std::stop_source stop;
    stop.request_stop();
    monitor.waitForChange(stop.get_token());
    EXPECT_FALSE(PcscMock::wasScardFunctionCalled("SCardGetStatusChange"));
    PcscMock::addReturnValueForScardFunctionCall("SCardGetStatusChange", SCARD_E_NO_SERVICE);
    EXPECT_THROW(monitor.waitForChange(std::stop_token {}), pcsc_cpp::ScardError);
    PcscMock::reset();
}

TEST(pcsc_cpp_test, readerMonitorNoReaders)
{
    pcsc_cpp::ReaderMonitor monitor;
    ASSERT_EQ(monitor.readers().size(), 1U);
    PcscMock::addReturnValueForScardFunctionCall("SCardListReaders", SCARD_E_NO_READERS_AVAILABLE);
    EXPECT_TRUE(monitor.readers().empty());
    PcscMock::reset();
    // The reader is now visible, but its arrival may already be in the PnP snapshot.
    PcscMock::addReturnValueForScardFunctionCall("SCardGetStatusChange", SCARD_E_CANCELLED);
    monitor.waitForChange({});
    EXPECT_TRUE(PcscMock::wasScardFunctionCalled("SCardListReaders"));
    EXPECT_FALSE(PcscMock::wasScardFunctionCalled("SCardGetStatusChange"));
    PcscMock::reset();
    EXPECT_EQ(monitor.readers().size(), 1U);
}

#ifdef __APPLE__
TEST(pcsc_cpp_test, readerMonitorCancelBeforeFirstReader)
{
    PcscMock::addReturnValueForScardFunctionCall("SCardListReaders", SCARD_E_NO_READERS_AVAILABLE);
    pcsc_cpp::ReaderMonitor monitor;
    monitor.readers();
    PcscMock::reset();
    std::stop_source stop;
    stop.request_stop();
    monitor.waitForChange(stop.get_token());
    EXPECT_FALSE(PcscMock::wasScardFunctionCalled("SCardListReaders"));
}
#endif
