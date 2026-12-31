// *******************************************************************************
// Copyright (c) 2026 Contributors to the Eclipse Foundation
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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_reactor_mock.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <string_view>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{
namespace test
{

namespace
{
using Byte = config_management::mw_com_types::ArrayValueType;
using ParameterSetName = config_management::mw_com_types::ParameterSetName;
using ParameterSetPayload = config_management::mw_com_types::ParameterSetPayload;
using UpdateParameterSetResult = config_management::mw_com_types::UpdateParameterSetResult;
using Allocator = score::memory::shared::PolymorphicOffsetPtrAllocator<Byte>;

template <typename Array>
void FillArray(Array& result, const std::string_view value)
{
    result.ReserveOnce(value.size());
    for (const auto character : value)
    {
        result.emplace_back(static_cast<Byte>(character));
    }
}
}  // namespace

class ConfigCalibrationServiceTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        reactor_mock_ = std::make_shared<ConfigCalibrationServiceReactorMock>();
        ConfigCalibrationSkeleton skeleton{};
        skeleton_state_ = skeleton.GetState();
        service_ = std::make_unique<ConfigCalibrationService>(std::move(skeleton), reactor_mock_);
    }

    std::shared_ptr<ConfigCalibrationServiceReactorMock> reactor_mock_;
    std::shared_ptr<ConfigCalibrationSkeletonFakeState> skeleton_state_;
    std::unique_ptr<ConfigCalibrationService> service_;
};

TEST(ConfigCalibrationServiceConstructionTest, ConstructionWithNullReactorTerminates)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::"
                   "ConfigCalibrationService()");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("Description", "Verifies that construction with a nullptr reactor violates the precondition.");

    EXPECT_DEATH(ConfigCalibrationService(ConfigCalibrationSkeleton{}, nullptr), "");
}

TEST_F(ConfigCalibrationServiceTest, StartRegistersHandlerAndOffersService)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::Start()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "Verifies that Start registers the handler and offers the service.");

    ASSERT_TRUE(service_->Start().has_value());

    EXPECT_TRUE(skeleton_state_->offered);
    EXPECT_TRUE(static_cast<bool>(skeleton_state_->update_parameter_set_handler));
}

TEST_F(ConfigCalibrationServiceTest, StartReturnsRegistrationFailure)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::Start()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "Verifies that handler registration failure is returned without offering the service.");

    skeleton_state_->fail_registration = true;

    EXPECT_FALSE(service_->Start().has_value());
    EXPECT_FALSE(skeleton_state_->offered);
}

TEST_F(ConfigCalibrationServiceTest, StartReturnsOfferFailure)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::Start()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "Verifies that Start returns the service offering failure.");

    skeleton_state_->fail_offer = true;

    EXPECT_FALSE(service_->Start().has_value());
    EXPECT_FALSE(skeleton_state_->offered);
}

TEST_F(ConfigCalibrationServiceTest, StopWithdrawsService)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::Stop()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "Verifies that Stop withdraws the offered service.");

    ASSERT_TRUE(service_->Start().has_value());

    service_->Stop();

    EXPECT_FALSE(skeleton_state_->offered);
}

TEST_F(ConfigCalibrationServiceTest, DestructorWithdrawsService)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::~"
                   "ConfigCalibrationService()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "Verifies that destruction withdraws the offered service.");

    ASSERT_TRUE(service_->Start().has_value());

    service_.reset();

    EXPECT_FALSE(skeleton_state_->offered);
}

TEST_F(ConfigCalibrationServiceTest, HandlerForwardsPayloadAndReturnsSuccess)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Verification of the control flow and data flow");
    RecordProperty("Verifies",
                   "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::UpdateParameterSet()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "Verifies that the handler forwards the name and payload and returns success.");

    ASSERT_TRUE(service_->Start().has_value());
    ParameterSetName name{Allocator{}};
    ParameterSetPayload payload{Allocator{}};
    FillArray(name, "set");
    FillArray(payload, "{\"x\":1}");
    EXPECT_CALL(*reactor_mock_, UpdateParameterSet(score::cpp::string_view{"set"}, score::cpp::string_view{"{\"x\":1}"}))
        .WillOnce(::testing::Return(score::Result<void>{}));
    auto result = UpdateParameterSetResult::kUnknownError;

    skeleton_state_->update_parameter_set_handler(result, name, payload);

    EXPECT_EQ(result, UpdateParameterSetResult::kOk);
}

TEST_F(ConfigCalibrationServiceTest, HandlerMapsReactorErrors)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Verification of the control flow and data flow");
    RecordProperty("Verifies",
                   "score::config_management::config_daemon::runtime_calibration::ConfigCalibrationService::UpdateParameterSet()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "Verifies the mapping of known and unknown reactor errors to service results.");

    ASSERT_TRUE(service_->Start().has_value());
    ParameterSetName name{Allocator{}};
    ParameterSetPayload payload{Allocator{}};
    FillArray(name, "set");
    FillArray(payload, "{}");
    const std::pair<UpdateParameterSetError, UpdateParameterSetResult> error_cases[] = {
        {UpdateParameterSetError::kParsingError, UpdateParameterSetResult::kParsingError},
        {UpdateParameterSetError::kParameterSetNotFound, UpdateParameterSetResult::kParameterSetNotFound},
        {UpdateParameterSetError::kParametersNotFound, UpdateParameterSetResult::kParametersNotFound},
        {UpdateParameterSetError::kSendLastUpdatedParameterSetFailed,
         UpdateParameterSetResult::kSendLastUpdatedParameterSetFailed},
        {UpdateParameterSetError::kParameterSetNotCalibratable, UpdateParameterSetResult::kParameterSetNotCalibratable},
        {static_cast<UpdateParameterSetError>(0xff), UpdateParameterSetResult::kUnknownError},
    };

    for (const auto& [error, expected_result] : error_cases)
    {
        EXPECT_CALL(*reactor_mock_, UpdateParameterSet(score::cpp::string_view{"set"}, score::cpp::string_view{"{}"}))
            .WillOnce(::testing::Return(score::Unexpected{error}));
        auto result = UpdateParameterSetResult::kOk;

        skeleton_state_->update_parameter_set_handler(result, name, payload);

        EXPECT_EQ(result, expected_result);
    }
}

}  // namespace test
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
