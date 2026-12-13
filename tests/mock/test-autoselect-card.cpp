// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: MIT

#include "../common/selectcard.hpp"

#include "atrs.hpp"
#include "pcsc-cpp/comp_winscard.hpp"

#include <gtest/gtest.h>

using namespace electronic_id;

TEST(electronic_id_test, waitForCardsDetectsSupportedReplacement)
{
    int updates = 0;
    const auto cards = waitForCards({}, [&](std::exception_ptr error) {
        EXPECT_THROW(std::rethrow_exception(error), AutoSelectFailed);
        PcscMock::setAtr(ESTEID_IDEMIA_V1_ATR);
        return ++updates == 1;
    });
    EXPECT_EQ(updates, 1);
    PcscMock::reset();
    ASSERT_EQ(cards.size(), 1U);
    EXPECT_EQ(cards.front()->name(), "EstEID IDEMIA v1");
}

TEST(electronic_id_test, availableSupportedCardsTranslatesServiceFailure)
{
    PcscMock::setAtr(ESTEID_IDEMIA_V1_ATR);
    PcscMock::addReturnValueForScardFunctionCall("SCardConnect", SCARD_E_NO_SERVICE);
    try {
        availableSupportedCards();
        ADD_FAILURE() << "Expected card selection to fail";
    } catch (const AutoSelectFailed& error) {
        EXPECT_EQ(error.reason(), AutoSelectFailed::Reason::SERVICE_NOT_RUNNING);
    }
    PcscMock::reset();
}

TEST(electronic_id_test, waitForCardsRetriesServiceFailure)
{
    PcscMock::setAtr(ESTEID_IDEMIA_V1_ATR);
    PcscMock::addReturnValueForScardFunctionCall("SCardConnect", SCARD_E_NO_SERVICE);
    int updates = 0;
    const auto cards = waitForCards({}, [&](std::exception_ptr error) {
        EXPECT_THROW(std::rethrow_exception(error), pcsc_cpp::ScardServiceNotRunningError);
        PcscMock::addReturnValueForScardFunctionCall("SCardConnect", SCARD_S_SUCCESS);
        return ++updates == 1;
    });
    PcscMock::reset();
    EXPECT_EQ(updates, 1);
    EXPECT_EQ(cards.size(), 1U);
}

TEST(electronic_id_test, waitForCardsCancelFromCallback)
{
    std::stop_source stop;
    const auto cards = waitForCards(stop.get_token(), [&](std::exception_ptr) {
        stop.request_stop();
        return true;
    });
    EXPECT_TRUE(cards.empty());
    PcscMock::reset();
}

TEST(electronic_id_test, waitForCardsPropagatesRejectedError)
{
    EXPECT_THROW(waitForCards({}, [](std::exception_ptr) { return false; }), AutoSelectFailed);
    PcscMock::reset();
}

TEST(electronic_id_test, autoSelectFailureWithUnsupportedCard)
{
    EXPECT_THROW({ autoSelectSupportedCard(); }, AutoSelectFailed);
}

TEST(electronic_id_test, autoSelectSuccessWithSupportedCardEstIDEMIA)
{
    PcscMock::setAtr(ESTEID_IDEMIA_V1_ATR);
    auto result = autoSelectSupportedCard();
    EXPECT_TRUE(result);
    EXPECT_EQ(result->name(), "EstEID IDEMIA v1");
    PcscMock::reset();
}

TEST(electronic_id_test, autoSelectSuccessWithSupportedCardLatV2)
{
    PcscMock::setAtr(LATEID_IDEMIA_V2_ATR);
    auto result = autoSelectSupportedCard();
    EXPECT_TRUE(result);
    EXPECT_EQ(result->name(), "LatEID IDEMIA v2");
    PcscMock::reset();
}

TEST(electronic_id_test, autoSelectSuccessWithSupportedCardFinV3)
{
    PcscMock::setAtr(FINEID_V3_ATR);
    auto result = autoSelectSupportedCard();
    EXPECT_TRUE(result);
    EXPECT_EQ(result->name(), "FinEID v3");
    PcscMock::reset();
}

TEST(electronic_id_test, autoSelectSuccessWithSupportedCardFinV4)
{
    PcscMock::setAtr(FINEID_V4_ATR);
    auto result = autoSelectSupportedCard();
    EXPECT_TRUE(result);
    EXPECT_EQ(result->name(), "FinEID v4");
    PcscMock::reset();
}
