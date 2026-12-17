// *******************************************************************************
// Copyright (c) 2025 Contributors to the Eclipse Foundation
//
// See the NOTICE file(s) distributed with this work for additional
// information regarding copyright ownership.
//
// This program and the accompanying materials are made available under the
// terms of the Apache License Version 2.0 which is available at
// https://www.apache.org/licenses/LICENSE-2.0
//
// SPDX-License-Identifier: Apache-2.0
// *******************************************************************************

#include "score/config_management/config_provider/code/proxies/details/internal_config_provider_impl.h"

#include "score/config_management/lib/mw_com_types/internal_config_provider_type.h"

#include "score/config_management/config_provider/code/config_provider/error/error.h"
#include "score/mw/log/logging.h"
#include "score/mw/log/recorder_mock.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <score/stop_token.hpp>

#include <chrono>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <tuple>
#include <vector>

namespace score
{
namespace config_management
{
namespace config_provider
{

using score::config_management::config_provider::ConfigProviderError;

namespace
{

const std::chrono::milliseconds kZeroTimeout{0};
const score::config_management::config_provider::AdditionalShmSizing kSizing{/*max_payload_size=*/64U,
                                                                             /*max_name_length=*/16U};
using MwComInitialQualifierStateType = score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState;

class InternalConfigProviderTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        auto proxy = std::make_unique<InternalConfigProvider::InternalMwComProxy>();
        state_ = proxy->GetState();
        unit_ = std::make_unique<InternalConfigProvider>(std::move(proxy));
    }

    std::shared_ptr<InternalConfigProviderProxyFakeState> state_;
    std::unique_ptr<InternalConfigProvider> unit_;
};

TEST_F(InternalConfigProviderTest, ConstructorSubscribesToInitialQualifierState)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::config_provider::InternalConfigProvider::InternalConfigProvider()");
    RecordProperty("Description", "This test verifies a successful creation of InternalConfigProvider.");

    EXPECT_EQ(state_->initial_qualifier_state_subscriptions, 1U);
}

TEST_F(InternalConfigProviderTest, ConstructorDrainsInitialQualifierStateSampleAlreadyReceivedBeforeSubscribe)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description",
                   "Successful construction drains an already-received qualifier sample for cached reads and "
                   "immediate callback delivery.");

    auto proxy = std::make_unique<InternalConfigProvider::InternalMwComProxy>();
    auto state = proxy->GetState();
    state->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);

    InternalConfigProvider provider{std::move(proxy)};

    EXPECT_TRUE(state->initial_qualifier_state_subscribed);
    EXPECT_TRUE(state->initial_qualifier_state_samples.empty());
    EXPECT_EQ(provider.GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kQualified);

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result = provider.RegisterOnChangedInitialQualifierState(
        [&received_states](const InitialQualifierState& qualifier_state) {
            received_states.push_back(qualifier_state);
        });

    ASSERT_TRUE(registration_result.has_value());
    EXPECT_THAT(received_states, ::testing::ElementsAre(InitialQualifierState::kQualified));
}

class InternalConfigProviderSubscriptionLoggingTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        score::mw::log::SetLogRecorder(&recorder_);
    }

    void TearDown() override
    {
        score::mw::log::SetLogRecorder(nullptr);
    }

    ::testing::NiceMock<score::mw::log::RecorderMock> recorder_{};
};

TEST_F(InternalConfigProviderSubscriptionLoggingTest,
       Constructor_GivenReceiveHandlerRegistrationFailure_ExpectErrorLoggedWithoutSubscriptionOrSampleDrain)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description",
                   "Receive-handler registration failure is logged and prevents subscription and sample draining.");

    auto proxy = std::make_unique<InternalConfigProvider::InternalMwComProxy>();
    auto state = proxy->GetState();
    state->fail_initial_qualifier_state_set_receive_handler = true;
    state->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);
    const score::mw::log::SlotHandle handle{1};
    EXPECT_CALL(recorder_, StartRecord(::testing::_, ::testing::_)).Times(::testing::AnyNumber());
    EXPECT_CALL(recorder_, StartRecord(::testing::StrEq("CfgP"), score::mw::log::LogLevel::kError))
        .WillOnce(::testing::Return(handle));
    EXPECT_CALL(recorder_, LogStringView(::testing::_, ::testing::_)).Times(::testing::AnyNumber());
    EXPECT_CALL(recorder_, LogStringView(handle, ": Failed to register InitialQualifierState receive handler: "))
        .Times(1);

    InternalConfigProvider provider{std::move(proxy)};

    EXPECT_EQ(state->initial_qualifier_state_subscriptions, 0U);
    EXPECT_FALSE(state->initial_qualifier_state_subscribed);
    EXPECT_TRUE(state->initial_qualifier_state_receive_handler.empty());
    EXPECT_THAT(state->initial_qualifier_state_samples,
                ::testing::ElementsAre(MwComInitialQualifierStateType::kQualified));
    EXPECT_EQ(provider.GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kUndefined);
}

TEST_F(InternalConfigProviderSubscriptionLoggingTest, ConstructorLogsSubscriptionFailure)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "Qualifier subscription failure is logged and leaves the field unsubscribed.");

    auto proxy = std::make_unique<InternalConfigProvider::InternalMwComProxy>();
    auto state = proxy->GetState();
    state->fail_initial_qualifier_state_subscribe = true;
    const score::mw::log::SlotHandle handle{1};
    EXPECT_CALL(recorder_, StartRecord(::testing::_, ::testing::_)).Times(::testing::AnyNumber());
    EXPECT_CALL(recorder_, StartRecord(::testing::StrEq("CfgP"), score::mw::log::LogLevel::kError))
        .WillOnce(::testing::Return(handle));
    EXPECT_CALL(recorder_, LogStringView(::testing::_, ::testing::_)).Times(::testing::AnyNumber());
    EXPECT_CALL(recorder_, LogStringView(handle, ": Failed to subscribe to InitialQualifierState updates: ")).Times(1);

    InternalConfigProvider unit{std::move(proxy)};

    EXPECT_EQ(state->initial_qualifier_state_subscriptions, 1U);
    EXPECT_FALSE(state->initial_qualifier_state_subscribed);
}

TEST_F(InternalConfigProviderSubscriptionLoggingTest, TrySubscribeLogsAndReturnsFalseWhenEventSubscriptionFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "Parameter-set event subscription failure is logged and reported to the caller.");

    auto proxy = std::make_unique<InternalConfigProvider::InternalMwComProxy>();
    auto state = proxy->GetState();
    state->fail_last_updated_subscribe = true;
    const score::mw::log::SlotHandle handle{1};
    EXPECT_CALL(recorder_, StartRecord(::testing::_, ::testing::_)).Times(::testing::AnyNumber());
    EXPECT_CALL(recorder_, StartRecord(::testing::StrEq("CfgP"), score::mw::log::LogLevel::kError))
        .WillOnce(::testing::Return(handle));
    EXPECT_CALL(recorder_, LogStringView(::testing::_, ::testing::_)).Times(::testing::AnyNumber());
    EXPECT_CALL(recorder_, LogStringView(handle, ": Failed to subscribe to LastUpdatedParameterSet event: ")).Times(1);
    InternalConfigProvider unit{std::move(proxy)};

    EXPECT_FALSE(unit.TrySubscribeToLastUpdatedParameterSetEvent(score::cpp::stop_token{}, [](const std::string_view) {}));
    EXPECT_EQ(state->last_updated_subscriptions, 1U);
}

TEST_F(InternalConfigProviderTest, DestructorUnsubscribesFromEventsAndClearsReceiveHandler)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description",
                   "This test verifies the destructor unsubscribes before clearing the receive handler.");

    unit_.reset();

    EXPECT_EQ(state_->last_updated_unsubscriptions, 1U);
    EXPECT_EQ(state_->initial_qualifier_state_unsubscriptions, 1U);
    EXPECT_EQ(state_->initial_qualifier_state_receive_handler_unsets, 1U);
    EXPECT_FALSE(state_->initial_qualifier_state_subscribed_when_handler_unset);
    EXPECT_TRUE(state_->initial_qualifier_state_receive_handler.empty());
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_GivenEmptyCallback_ExpectErrorAndAllowRetry)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "An empty qualifier callback is rejected without preventing a valid retry.");

    const auto empty_result = unit_->RegisterOnChangedInitialQualifierState({});

    ASSERT_FALSE(empty_result.has_value());
    EXPECT_EQ(empty_result.error(), ConfigProviderError::kEmptyCallbackProvided);
    const auto registration_result = unit_->RegisterOnChangedInitialQualifierState([](const InitialQualifierState&) {});
    EXPECT_TRUE(registration_result.has_value());
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_GivenExistingCallback_ExpectError)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "Duplicate registration is rejected while the original callback remains active.");

    std::vector<InitialQualifierState> received_states;
    ASSERT_TRUE(unit_
                    ->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
                        received_states.push_back(state);
                    })
                    .has_value());
    bool replacement_invoked{false};

    const auto result =
        unit_->RegisterOnChangedInitialQualifierState([&replacement_invoked](const InitialQualifierState&) {
            replacement_invoked = true;
        });

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ConfigProviderError::kCallbackAlreadySet);
    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    EXPECT_THAT(received_states, ::testing::Contains(InitialQualifierState::kQualified));
    EXPECT_FALSE(replacement_invoked);
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_GivenReentrantRegistration_ExpectError)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description",
                   "Reentrant registration is rejected without deadlocking or replacing the original callback.");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    struct CallbackState
    {
        InternalConfigProvider* provider;
        std::vector<InitialQualifierState> received_states;
        bool replacement_invoked{false};
    } callback_state{unit_.get(), {}};

    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&callback_state](const InitialQualifierState& state) {
            callback_state.received_states.push_back(state);
            if (state == InitialQualifierState::kQualified)
            {
                const auto result = callback_state.provider->RegisterOnChangedInitialQualifierState(
                    [&callback_state](const InitialQualifierState&) {
                        callback_state.replacement_invoked = true;
                    });
                ASSERT_FALSE(result.has_value());
                EXPECT_EQ(result.error(), ConfigProviderError::kCallbackAlreadySet);
            }
        });

    ASSERT_TRUE(registration_result.has_value());
    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kUnqualified);
    EXPECT_THAT(callback_state.received_states,
                ::testing::ElementsAre(InitialQualifierState::kQualified, InitialQualifierState::kUnqualified));
    EXPECT_FALSE(callback_state.replacement_invoked);
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_FiresImmediatelyIfSampleAlreadyAvailable)
{
    RecordProperty("Priority", "3");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Description",
                   "This test verifies that RegisterOnChangedInitialQualifierState() immediately forwards the "
                   "InitialQualifierState value to the callback if a sample is already available at registration "
                   "time.");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);

    score::cpp::optional<InitialQualifierState> received_state{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_state](const InitialQualifierState& state) {
            received_state = state;
        });
    EXPECT_TRUE(registration_result.has_value());

    ASSERT_TRUE(received_state.has_value());
    EXPECT_EQ(received_state.value(), InitialQualifierState::kQualified);
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_FiresImmediatelyEvenWithoutPendingSample)
{
    RecordProperty("Priority", "3");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Description",
                   "This test verifies that RegisterOnChangedInitialQualifierState() immediately forwards the "
                   "current InitialQualifierState value to the callback, even if no new sample is pending via "
                   "the event/notification mechanism at registration time (per its documented contract: 'If a "
                   "value is already available at registration time, it is delivered immediately').");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    ASSERT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kQualified);

    score::cpp::optional<InitialQualifierState> received_state{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_state](const InitialQualifierState& state) {
            received_state = state;
        });
    EXPECT_TRUE(registration_result.has_value());

    ASSERT_TRUE(received_state.has_value());
    EXPECT_EQ(received_state.value(), InitialQualifierState::kQualified);
}

TEST_F(InternalConfigProviderTest,
       RegisterOnChangedInitialQualifierState_GivenNoReceivedSample_ExpectNotificationOnFirstSample)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Boundary test");
    RecordProperty("Description",
                   "Registration without received samples defers notification until the first pushed sample and "
                   "does not read the current proxy value.");

    state_->initial_qualifier_state_current_value = MwComInitialQualifierStateType::kQualified;

    score::cpp::optional<InitialQualifierState> received_state{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_state](const InitialQualifierState& state) {
            received_state = state;
        });
    EXPECT_TRUE(registration_result.has_value());

    EXPECT_FALSE(received_state.has_value());
    EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kUndefined);
    EXPECT_EQ(state_->initial_qualifier_state_get_calls, 0U);

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);

    ASSERT_TRUE(received_state.has_value());
    EXPECT_EQ(received_state.value(), InitialQualifierState::kQualified);
}

TEST_F(InternalConfigProviderTest,
       RegisterOnChangedInitialQualifierState_GivenSampleDrainedDuringRegistration_ExpectLatestStateDeliveredOnce)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description",
                   "A sample drained concurrently with registration is delivered without duplicate notifications.");

    std::promise<void> sample_drained{};
    auto sample_drained_future = sample_drained.get_future();
    std::promise<void> release_sample_drain{};
    const auto release_sample_drain_future = release_sample_drain.get_future().share();
    state_->on_initial_qualifier_state_samples_drained = [&]() {
        sample_drained.set_value();
        release_sample_drain_future.wait();
    };
    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);
    auto update = std::async(std::launch::async, [&]() {
        state_->initial_qualifier_state_receive_handler();
    });
    const auto sample_drained_status = sample_drained_future.wait_for(std::chrono::seconds{5});

    std::mutex received_states_mutex{};
    std::vector<InitialQualifierState> received_states{};
    std::promise<void> registration_started{};
    auto registration_started_future = registration_started.get_future();
    auto registration = std::async(std::launch::async, [&]() {
        registration_started.set_value();
        const auto registration_result =
            unit_->RegisterOnChangedInitialQualifierState([&](const InitialQualifierState& state) {
                const std::lock_guard lock{received_states_mutex};
                received_states.push_back(state);
            });
        EXPECT_TRUE(registration_result.has_value());
    });
    const auto registration_started_status = registration_started_future.wait_for(std::chrono::seconds{5});

    release_sample_drain.set_value();
    update.get();
    registration.get();

    ASSERT_EQ(sample_drained_status, std::future_status::ready);
    ASSERT_EQ(registration_started_status, std::future_status::ready);
    EXPECT_THAT(received_states, ::testing::ElementsAre(InitialQualifierState::kQualified));
    EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kQualified);
    EXPECT_TRUE(state_->initial_qualifier_state_samples.empty());
}

TEST_F(InternalConfigProviderTest,
       RegisterOnChangedInitialQualifierState_GivenSampleDuringInitialCallback_ExpectChangedStateDeliveredOnce)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description",
                   "A sample processed while the initial callback is running is delivered once after that callback.");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kInProgress);

    struct CallbackState
    {
        std::mutex mutex{};
        std::vector<InitialQualifierState> received_states{};
        std::promise<void> initial_callback_started{};
        std::shared_future<void> release_initial_callback{};
        bool initial_callback_finished{false};
    };
    CallbackState callback_state{};
    auto initial_callback_started_future = callback_state.initial_callback_started.get_future();
    std::promise<void> release_initial_callback{};
    callback_state.release_initial_callback = release_initial_callback.get_future().share();
    std::promise<void> sample_drained{};
    auto sample_drained_future = sample_drained.get_future();
    state_->on_initial_qualifier_state_samples_drained = [&]() {
        sample_drained.set_value();
    };

    auto registration = std::async(std::launch::async, [&]() {
        const auto registration_result =
            unit_->RegisterOnChangedInitialQualifierState([&callback_state](const InitialQualifierState& state) {
                {
                    const std::lock_guard lock{callback_state.mutex};
                    callback_state.received_states.push_back(state);
                    if (state == InitialQualifierState::kQualified)
                    {
                        EXPECT_TRUE(callback_state.initial_callback_finished);
                    }
                }
                if (state == InitialQualifierState::kInProgress)
                {
                    callback_state.initial_callback_started.set_value();
                    callback_state.release_initial_callback.wait();
                    const std::lock_guard lock{callback_state.mutex};
                    callback_state.initial_callback_finished = true;
                }
            });
        EXPECT_TRUE(registration_result.has_value());
    });
    const auto initial_callback_status = initial_callback_started_future.wait_for(std::chrono::seconds{5});
    if (initial_callback_status != std::future_status::ready)
    {
        release_initial_callback.set_value();
        registration.get();
        ASSERT_EQ(initial_callback_status, std::future_status::ready);
    }

    auto update = std::async(std::launch::async, [&]() {
        state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    });
    const auto sample_drained_status = sample_drained_future.wait_for(std::chrono::seconds{5});
    if (sample_drained_status == std::future_status::ready)
    {
        EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kQualified);
        const std::lock_guard lock{callback_state.mutex};
        EXPECT_THAT(callback_state.received_states, ::testing::ElementsAre(InitialQualifierState::kInProgress));
    }

    release_initial_callback.set_value();
    registration.get();
    update.get();

    EXPECT_EQ(initial_callback_status, std::future_status::ready);
    EXPECT_EQ(sample_drained_status, std::future_status::ready);
    EXPECT_THAT(callback_state.received_states,
                ::testing::ElementsAre(InitialQualifierState::kInProgress, InitialQualifierState::kQualified));
    EXPECT_TRUE(state_->initial_qualifier_state_samples.empty());
}

TEST_F(InternalConfigProviderTest,
       RegisterOnChangedInitialQualifierState_GivenSampleDrainFailure_ExpectNotificationAfterRecovery)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty(
        "Description",
        "Sample-drain failure preserves the queued sample and defers notification until retrieval recovers.");

    state_->initial_qualifier_state_current_value = MwComInitialQualifierStateType::kQualified;
    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kUnqualified);
    state_->fail_initial_qualifier_state_get_new_samples = true;

    score::cpp::optional<InitialQualifierState> received_state{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_state](const InitialQualifierState& state) {
            received_state = state;
        });
    EXPECT_TRUE(registration_result.has_value());

    state_->initial_qualifier_state_receive_handler();

    EXPECT_FALSE(received_state.has_value());
    EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kUndefined);
    EXPECT_EQ(state_->initial_qualifier_state_get_calls, 0U);
    EXPECT_EQ(state_->initial_qualifier_state_samples.size(), 1U);

    state_->fail_initial_qualifier_state_get_new_samples = false;
    state_->initial_qualifier_state_receive_handler();

    ASSERT_TRUE(received_state.has_value());
    EXPECT_EQ(received_state.value(), InitialQualifierState::kUnqualified);
    EXPECT_TRUE(state_->initial_qualifier_state_samples.empty());
}

TEST_F(InternalConfigProviderTest,
       RegisterOnChangedInitialQualifierState_UsesCachedStateAndProcessesPendingSampleWithoutCurrentRead)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description",
                   "Registration delivers the cached state and a later receive-handler call processes the pending "
                   "sample without reading the current proxy value.");

    state_->initial_qualifier_state_current_value = MwComInitialQualifierStateType::kQualified;
    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);
    state_->initial_qualifier_state_receive_handler();
    EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kQualified);

    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kUnqualified);
    state_->fail_initial_qualifier_state_get = true;
    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());

    ASSERT_EQ(received_states.size(), 1U);
    EXPECT_EQ(received_states.front(), InitialQualifierState::kQualified);
    EXPECT_EQ(state_->initial_qualifier_state_get_calls, 0U);
    ASSERT_EQ(state_->initial_qualifier_state_samples.size(), 1U);

    state_->initial_qualifier_state_receive_handler();

    ASSERT_EQ(received_states.size(), 2U);
    EXPECT_EQ(received_states.back(), InitialQualifierState::kUnqualified);
    EXPECT_TRUE(state_->initial_qualifier_state_samples.empty());
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_ReceivesLaterPushNotification)
{
    RecordProperty("Priority", "3");
    RecordProperty("lobster-tracing", "ConfigProvider.GetInitialQualifierState");
    RecordProperty("Verifies", " 11397333");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("ASIL", "B");
    RecordProperty("Description",
                   "11397333: This test verifies that a callback registered via "
                   "RegisterOnChangedInitialQualifierState() is invoked again, with the new value, once a "
                   "subsequent InitialQualifierState update is delivered through the proxy receive handler "
                   "(in addition to the immediate invocation with the value known at registration time).");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kUnqualified);

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());

    ASSERT_EQ(received_states.size(), 1U);
    EXPECT_EQ(received_states[0], InitialQualifierState::kUnqualified);

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kUnqualified);

    EXPECT_EQ(received_states.size(), 1U);

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);

    ASSERT_EQ(received_states.size(), 2U);
    EXPECT_EQ(received_states[1], InitialQualifierState::kQualified);
}

TEST_F(InternalConfigProviderTest,
       InitialQualifierStateReceiveHandler_GivenCachedStateReadBeforeNotification_ExpectChangedStateDelivered)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description", "Reading cached state does not suppress a pending change notification.");

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());
    EXPECT_TRUE(received_states.empty());

    state_->initial_qualifier_state_current_value = MwComInitialQualifierStateType::kQualified;
    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);
    EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kUndefined);

    state_->initial_qualifier_state_receive_handler();

    ASSERT_EQ(received_states.size(), 1U);
    EXPECT_EQ(received_states[0], InitialQualifierState::kQualified);

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    EXPECT_EQ(received_states.size(), 1U);
}

TEST_F(InternalConfigProviderTest, InitialQualifierStateReceiveHandler_DoesNotReadCurrentValueWithoutSamples)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Boundary test");
    RecordProperty("Description",
                   "A receive-handler call without samples neither reads the proxy nor notifies clients.");

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());
    const auto get_calls_after_registration = state_->initial_qualifier_state_get_calls;

    state_->initial_qualifier_state_receive_handler();

    EXPECT_EQ(state_->initial_qualifier_state_get_calls, get_calls_after_registration);
    EXPECT_TRUE(received_states.empty());
}

TEST_F(InternalConfigProviderTest, InitialQualifierStateReceiveHandler_DoesNotReadCurrentValueWhenSampleInspectionFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description",
                   "Sample-inspection failure does not trigger a current-value proxy read or client notification.");

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());
    const auto get_calls_after_registration = state_->initial_qualifier_state_get_calls;
    state_->fail_initial_qualifier_state_get_num_new_samples = true;

    state_->initial_qualifier_state_receive_handler();

    EXPECT_EQ(state_->initial_qualifier_state_get_calls, get_calls_after_registration);
    EXPECT_TRUE(received_states.empty());
}

TEST_F(InternalConfigProviderTest, InitialQualifierStateReceiveHandler_DoesNotReadCurrentValueWhenSampleDrainFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty(
        "Description",
        "Sample-drain failure retains the sample without a current-value proxy read or client notification.");

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());
    const auto get_calls_after_registration = state_->initial_qualifier_state_get_calls;
    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);
    state_->fail_initial_qualifier_state_get_new_samples = true;

    state_->initial_qualifier_state_receive_handler();

    EXPECT_EQ(state_->initial_qualifier_state_get_calls, get_calls_after_registration);
    EXPECT_TRUE(received_states.empty());
    EXPECT_EQ(state_->initial_qualifier_state_samples.size(), 1U);
}

TEST_F(InternalConfigProviderTest, InitialQualifierStateReceiveHandler_UsesDrainedSampleWhenCurrentReadFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty(
        "Description",
        "The receive handler delivers the drained sample independently of current-value proxy read failures.");

    std::vector<InitialQualifierState> received_states{};
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&received_states](const InitialQualifierState& state) {
            received_states.push_back(state);
        });
    EXPECT_TRUE(registration_result.has_value());
    state_->initial_qualifier_state_samples.push_back(MwComInitialQualifierStateType::kQualified);
    state_->fail_initial_qualifier_state_get = true;

    state_->initial_qualifier_state_receive_handler();

    ASSERT_EQ(received_states.size(), 1U);
    EXPECT_EQ(received_states.back(), InitialQualifierState::kQualified);
    EXPECT_TRUE(state_->initial_qualifier_state_samples.empty());
}

TEST_F(InternalConfigProviderTest,
       RegisterOnChangedInitialQualifierState_DoesNotReplaceCallbackWhenReregisteredFromCallback)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description",
                   "Reregistration from a pushed callback is rejected while subsequent samples retain the original "
                   "callback.");

    struct CallbackState
    {
        InternalConfigProvider* provider;
        std::vector<InitialQualifierState> received_states{};
        std::size_t replacement_callback_invocations{0U};
        bool attempted_reregistration{false};
    };
    CallbackState callback_state{unit_.get()};

    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&callback_state](const InitialQualifierState& state) {
            callback_state.received_states.push_back(state);
            if (not callback_state.attempted_reregistration)
            {
                callback_state.attempted_reregistration = true;
                const auto result = callback_state.provider->RegisterOnChangedInitialQualifierState(
                    [&callback_state](const InitialQualifierState&) {
                        ++callback_state.replacement_callback_invocations;
                    });
                ASSERT_FALSE(result.has_value());
                EXPECT_EQ(result.error(), ConfigProviderError::kCallbackAlreadySet);
            }
        });
    EXPECT_TRUE(registration_result.has_value());

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kUnqualified);

    EXPECT_EQ(
        callback_state.received_states,
        (std::vector<InitialQualifierState>{InitialQualifierState::kQualified, InitialQualifierState::kUnqualified}));
    EXPECT_EQ(callback_state.replacement_callback_invocations, 0U);
}

TEST_F(InternalConfigProviderTest, RegisterOnChangedInitialQualifierState_CallbackCanQueryCurrentState)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description",
                   "This test verifies both immediate and pushed callbacks can query the current state without "
                   "deadlocking on the provider data mutex.");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kInProgress);

    std::vector<InitialQualifierState> queried_states{};
    const auto registration_result = unit_->RegisterOnChangedInitialQualifierState([&](const InitialQualifierState&) {
        queried_states.push_back(unit_->GetInitialQualifierState(kZeroTimeout));
    });
    EXPECT_TRUE(registration_result.has_value());

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);

    ASSERT_EQ(queried_states.size(), 2U);
    EXPECT_EQ(queried_states[0], InitialQualifierState::kInProgress);
    EXPECT_EQ(queried_states[1], InitialQualifierState::kQualified);
}

TEST_F(InternalConfigProviderTest, InitialQualifierStateReceiveHandler_ProgressesDuringParameterSetRequest)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty(
        "Description",
        "Qualifier notifications and cached-state queries progress while parameter-set allocation is blocked.");

    std::promise<void> allocation_started;
    auto allocation_started_future = allocation_started.get_future();
    std::promise<void> release_allocation;
    const auto release_allocation_future = release_allocation.get_future().share();
    state_->response_content = "{}";
    state_->on_allocate = [&]() {
        allocation_started.set_value();
        release_allocation_future.wait();
    };

    std::promise<InitialQualifierState> received_state;
    auto received_state_future = received_state.get_future();
    const auto registration_result =
        unit_->RegisterOnChangedInitialQualifierState([&](const InitialQualifierState& state) {
            if (state == InitialQualifierState::kQualified)
            {
                received_state.set_value(unit_->GetInitialQualifierState(kZeroTimeout));
            }
        });
    EXPECT_TRUE(registration_result.has_value());

    auto request = std::async(std::launch::async, [&]() {
        return unit_->GetParameterSet("MySet", kZeroTimeout, kSizing);
    });
    const auto allocation_status = allocation_started_future.wait_for(std::chrono::seconds{5});
    auto update = std::async(std::launch::async, [&]() {
        state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    });
    const auto notification_status = received_state_future.wait_for(std::chrono::milliseconds{100});

    release_allocation.set_value();
    update.get();
    const auto result = request.get();

    ASSERT_EQ(allocation_status, std::future_status::ready);
    EXPECT_EQ(notification_status, std::future_status::ready);
    ASSERT_EQ(received_state_future.wait_for(kZeroTimeout), std::future_status::ready);
    EXPECT_EQ(received_state_future.get(), InitialQualifierState::kQualified);
    EXPECT_TRUE(result.has_value());
}

class InternalConfigProviderGetInitialQualifierStatePassTest
    : public InternalConfigProviderTest,
      public ::testing::WithParamInterface<std::tuple<MwComInitialQualifierStateType, InitialQualifierState>>
{
};

TEST_P(InternalConfigProviderGetInitialQualifierStatePassTest, GetInitialQualifierState_Pass)
{
    RecordProperty("Priority", "3");
    RecordProperty("lobster-tracing", "ConfigProvider.GetInitialQualifierState");
    RecordProperty("Verifies", " 11397333");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("ASIL", "B");
    RecordProperty("Description",
                   "11397333: This test makes sure InternalConfigProvider can get InitialQualifierState through a "
                   "method GetInitialQualifierState.");

    state_->PublishInitialQualifierState(std::get<0>(GetParam()));

    const auto result = unit_->GetInitialQualifierState(kZeroTimeout);

    EXPECT_EQ(result, std::get<1>(GetParam()));
}

INSTANTIATE_TEST_SUITE_P(
    GetInitialQualifierStatePass,
    InternalConfigProviderGetInitialQualifierStatePassTest,
    testing::Values(
        std::make_tuple(MwComInitialQualifierStateType::kDefault, InitialQualifierState::kDefault),
        std::make_tuple(MwComInitialQualifierStateType::kInProgress, InitialQualifierState::kInProgress),
        std::make_tuple(MwComInitialQualifierStateType::kQualified, InitialQualifierState::kQualified),
        std::make_tuple(MwComInitialQualifierStateType::kQualifying, InitialQualifierState::kQualifying),
        std::make_tuple(MwComInitialQualifierStateType::kUnqualified, InitialQualifierState::kUnqualified),
        std::make_tuple(MwComInitialQualifierStateType::kUndefined, InitialQualifierState::kUndefined),
        std::make_tuple(static_cast<MwComInitialQualifierStateType>(
                            std::numeric_limits<std::underlying_type_t<MwComInitialQualifierStateType>>::max()),
                        InitialQualifierState::kUndefined)));

TEST_F(InternalConfigProviderTest, GetInitialQualifierStateWithoutSampleReturnsUndefined)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Boundary test");
    RecordProperty("Description", "This test verifies kUndefined is returned while no sample was received.");

    EXPECT_EQ(unit_->GetInitialQualifierState(kZeroTimeout), InitialQualifierState::kUndefined);
}

TEST_F(InternalConfigProviderTest, GetInitialQualifierState_GivenTimeout_ExpectCachedStateWithoutProxyRead)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description", "A nonzero timeout still returns the cached qualifier without reading the proxy.");

    state_->PublishInitialQualifierState(MwComInitialQualifierStateType::kQualified);
    state_->initial_qualifier_state_current_value = MwComInitialQualifierStateType::kUnqualified;
    const auto get_calls_before_query = state_->initial_qualifier_state_get_calls;

    EXPECT_EQ(unit_->GetInitialQualifierState(std::chrono::milliseconds{1000}), InitialQualifierState::kQualified);
    EXPECT_EQ(state_->initial_qualifier_state_get_calls, get_calls_before_query);
}

TEST_F(InternalConfigProviderTest, GetParameterSetReturnsParsedJson)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description", "This test verifies the returned payload is parsed and the request is forwarded.");
    state_->response_content = R"({"a":1})";

    const auto result = unit_->GetParameterSet("MySet", kZeroTimeout, kSizing);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(state_->last_requested_name, "MySet");
    EXPECT_EQ(state_->last_requested_max_payload_size, kSizing.max_payload_size);
}

TEST_F(InternalConfigProviderTest, GetParameterSetFailsForTooLongName)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "This test verifies names exceeding max_name_length are rejected.");

    const auto result = unit_->GetParameterSet(std::string(kSizing.max_name_length + 1U, 'n'), kZeroTimeout, kSizing);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ConfigProviderError::kParameterSetNameTooLong);
}

TEST_F(InternalConfigProviderTest, GetParameterSetFailsWhenAllocationFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "This test verifies an allocation failure of the method arguments is reported.");
    state_->fail_allocate = true;

    const auto result = unit_->GetParameterSet("MySet", kZeroTimeout, kSizing);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ConfigProviderError::kMethodArgumentAllocationFailed);
}

TEST_F(InternalConfigProviderTest, GetParameterSetFailsWhenCallFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "This test verifies a failing method call is reported.");
    state_->fail_call = true;

    const auto result = unit_->GetParameterSet("MySet", kZeroTimeout, kSizing);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ConfigProviderError::kGetParameterSetCallFailed);
}

TEST_F(InternalConfigProviderTest, GetParameterSetMapsNotFoundSentinel)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "This test verifies the not-found sentinel maps to kParameterSetNotFound.");
    state_->response_content = std::string{config_daemon::mw_com_icp_types::kParameterSetNotFoundContent};

    const auto result = unit_->GetParameterSet("MySet", kZeroTimeout, kSizing);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ConfigProviderError::kParameterSetNotFound);
}

TEST_F(InternalConfigProviderTest, GetParameterSetMapsPayloadTooLargeSentinel)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "This test verifies the too-large sentinel maps to kParameterSetPayloadTooLarge.");
    state_->response_content = std::string{config_daemon::mw_com_icp_types::kParameterSetPayloadTooLargeContent};

    const auto result = unit_->GetParameterSet("MySet", kZeroTimeout, kSizing);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), ConfigProviderError::kParameterSetPayloadTooLarge);
}

TEST_F(InternalConfigProviderTest, TrySubscribeSubscribesToLastUpdatedParameterSet)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description", "This test verifies the event subscription.");

    EXPECT_TRUE(unit_->TrySubscribeToLastUpdatedParameterSetEvent(score::cpp::stop_token{}, [](const std::string_view) {}));
    EXPECT_EQ(state_->last_updated_subscriptions, 1U);
}

TEST_F(InternalConfigProviderTest, PollingRoutineReportsLastUpdatedParameterSets)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description", "This test verifies updated parameter set names reach the callback.");

    std::promise<std::string> reported;
    auto reported_future = reported.get_future();
    std::once_flag once;
    ASSERT_TRUE(unit_->TrySubscribeToLastUpdatedParameterSetEvent(score::cpp::stop_token{},
                                                                  [&reported, &once](const std::string_view name) {
                                                                      std::call_once(once, [&] {
                                                                          reported.set_value(std::string{name});
                                                                      });
                                                                  }));
    state_->last_updated_samples.push_back("UpdatedSet");

    unit_->StartParameterSetUpdatePollingRoutine(score::cpp::nullopt, std::chrono::milliseconds{10});

    ASSERT_EQ(reported_future.wait_for(std::chrono::seconds{5}), std::future_status::ready);
    EXPECT_EQ(reported_future.get(), "UpdatedSet");
    unit_->StopParameterSetUpdatePollingRoutine();
}

TEST_F(InternalConfigProviderTest, CheckParameterSetUpdatesDoesNotReportWhenSampleRetrievalFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("TestType", "Negative test");
    RecordProperty("Description", "This test verifies a failing sample retrieval produces no callback.");

    bool called{false};
    ASSERT_TRUE(unit_->TrySubscribeToLastUpdatedParameterSetEvent(score::cpp::stop_token{}, [&called](const std::string_view) {
        called = true;
    }));
    state_->last_updated_samples.push_back("UpdatedSet");
    state_->fail_last_updated_get_new_samples = true;

    unit_->CheckParameterSetUpdates();

    EXPECT_FALSE(called);
}

}  // namespace
}  // namespace config_provider
}  // namespace config_management
}  // namespace score
