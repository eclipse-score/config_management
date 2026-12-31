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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/details/factory_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory/project_factory_mock.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_skeleton.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

using testing::ByMove;
using testing::Return;

TEST(FactoryImplTest, CreateCalibrationServiceInvokesImplementation)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateCalibrationService()");
    RecordProperty("DerivationTechnique",
                   "Analyzing architecture and design to determine interfaces and allowed values");
    RecordProperty("Description",
                   "This test ensures that CreateCalibrationService() is called on the concrete implementation");

    FactoryImpl unit{std::make_unique<::testing::NiceMock<ProjectFactoryMock>>()};
    auto last_updated_parameter_set_sender = [](const std::string_view) noexcept {
        return true;
    };

    auto provided_service =
        unit.CreateCalibrationService(nullptr, std::move(last_updated_parameter_set_sender), nullptr);
    ASSERT_NE(nullptr, provided_service.get());
    EXPECT_EQ(provided_service->Size(), 1U);
}

TEST(FactoryImplTest, CreateCalibrationServiceReturnsNullptrWhenSkeletonCreationFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateCalibrationService()");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("Description",
                   "This test ensures that CreateCalibrationService() returns nullptr when skeleton creation fails");

    struct FailCreateGuard
    {
        FailCreateGuard()
        {
            ConfigCalibrationSkeleton::FailCreate() = true;
        }
        ~FailCreateGuard()
        {
            ConfigCalibrationSkeleton::FailCreate() = false;
        }
    } fail_create_guard{};

    FactoryImpl unit{std::make_unique<::testing::NiceMock<ProjectFactoryMock>>()};
    auto last_updated_parameter_set_sender = [](const std::string_view) noexcept {
        return true;
    };

    auto provided_service =
        unit.CreateCalibrationService(nullptr, std::move(last_updated_parameter_set_sender), nullptr);
    EXPECT_EQ(nullptr, provided_service);
}

TEST(FactoryImplTest, CreateCalibrationEnablerInvokesImplementation)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateCalibrationEnabler()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures that CreateCalibrationEnabler() forwards to the injected ProjectFactory.");

    auto project_factory = std::make_unique<ProjectFactoryMock>();
    score::cpp::stop_source stop_source;

    EXPECT_CALL(*project_factory, CreateCalibrationEnabler(testing::_)).WillOnce(Return(ByMove(nullptr)));

    FactoryImpl unit{std::move(project_factory)};

    EXPECT_EQ(nullptr, unit.CreateCalibrationEnabler(stop_source.get_token()));
}

TEST(FactoryImplTest, CreateServiceTogglerReturnsConcreteObject)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateServiceToggler()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures that CreateServiceToggler() returns a valid concrete ServiceToggler object");

    FactoryImpl unit{std::make_unique<::testing::NiceMock<ProjectFactoryMock>>()};

    auto toggler = unit.CreateServiceToggler(ConfigCalibrationServiceCreator{});
    ASSERT_NE(nullptr, toggler.get());
}

TEST(FactoryImplTest, CreateCalibrationUpdateObserverInvokesImplementation)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty(
        "Verifies",
        "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateCalibrationUpdateObserver()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures that CreateCalibrationUpdateObserver() forwards to the injected "
                   "ProjectFactory.");

    auto project_factory = std::make_unique<ProjectFactoryMock>();
    EXPECT_CALL(*project_factory, CreateCalibrationUpdateObserver()).WillOnce(Return(nullptr));

    FactoryImpl unit{std::move(project_factory)};

    EXPECT_EQ(nullptr, unit.CreateCalibrationUpdateObserver());
}

TEST(FactoryImplTest, CreateCalibrationEnablerReturnsNullptrWhenProjectFactoryIsNull)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateCalibrationEnabler()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures that CreateCalibrationEnabler() returns nullptr when no ProjectFactory is "
                   "injected.");

    FactoryImpl unit{nullptr};
    score::cpp::stop_source stop_source;

    EXPECT_EQ(nullptr, unit.CreateCalibrationEnabler(stop_source.get_token()));
}

TEST(FactoryImplTest, CreateCalibrationUpdateObserverReturnsNullptrWhenProjectFactoryIsNull)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty(
        "Verifies",
        "::score::config_management::config_daemon::runtime_calibration::FactoryImpl::CreateCalibrationUpdateObserver()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures that CreateCalibrationUpdateObserver() returns nullptr when no ProjectFactory "
                   "is injected.");

    FactoryImpl unit{nullptr};

    EXPECT_EQ(nullptr, unit.CreateCalibrationUpdateObserver());
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
