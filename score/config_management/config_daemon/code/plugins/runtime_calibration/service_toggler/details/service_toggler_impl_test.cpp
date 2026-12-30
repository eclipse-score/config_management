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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/details/service_toggler_impl.h"

#include "score/mw/service/managed_service.h"

#include "score/result/error.h"
#include "score/result/error_domain.h"

#include "gmock/gmock.h"
#include "gtest/gtest.h"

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

class FakeErrorDomain final : public score::result::ErrorDomain
{
  public:
    std::string_view MessageFor(const score::result::ErrorCode&) const noexcept override
    {
        return "arbitrary fake error";
    }
};

constexpr FakeErrorDomain kFakeErrorDomain{};

}  // namespace

class ManagedServiceMock : public score::mw::service::ManagedService
{
  public:
    ManagedServiceMock()
    {
        // Emplace() calls Start() before the test can retrieve the service from the container.
        EXPECT_CALL(*this, Start()).Times(1).WillOnce(::testing::Return(score::Result<void>{}));
    }

    MOCK_METHOD(score::Result<void>, Start, (), (override));
    MOCK_METHOD(void, Stop, (), (noexcept, override));
};

class ServiceTogglerImplTest : public ::testing::Test
{
  protected:
    ConfigCalibrationServiceCreator MakeCreator()
    {
        return [this]() -> std::unique_ptr<score::mw::service::ProvidedServicesContainer> {
            ++creation_count_;
            if (creation_fails_)
            {
                return nullptr;
            }
            auto services = std::make_unique<score::mw::service::ProvidedServicesContainer>();
            EXPECT_TRUE(services->Emplace<testing::NiceMock<ManagedServiceMock>>().has_value());
            service_mock_ = services->Get<ManagedServiceMock>();
            return services;
        };
    }

    std::uint32_t creation_count_{0U};
    bool creation_fails_{false};
    ManagedServiceMock* service_mock_{nullptr};
};

TEST_F(ServiceTogglerImplTest, StartStopService)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("Description", "This test verifies success of starting/stopping ConfigCalibration service");

    ServiceTogglerImpl unit{MakeCreator()};
    EXPECT_EQ(creation_count_, 0U);

    // Enabling creates the service, which gets started by Emplace().
    unit.ToggleInterface(true);
    EXPECT_EQ(creation_count_, 1U);

    // Disabling stops the service.
    EXPECT_CALL(*service_mock_, Stop()).Times(1);
    unit.ToggleInterface(false);
    EXPECT_EQ(creation_count_, 1U);
}

TEST_F(ServiceTogglerImplTest, ServiceIsNotAvailable)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "score::config_management::config_daemon::runtime_calibration::ServiceToggler::ToggleInterface()");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("Description", "This test covers a code when ConfigCalibration service in not available");

    ServiceTogglerImpl unit{ConfigCalibrationServiceCreator{}};

    unit.ToggleInterface(true);
}

TEST_F(ServiceTogglerImplTest, ServiceIsAreadyEnabled)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("Description", "This test verifies service is not enabled twice");

    ServiceTogglerImpl unit{MakeCreator()};

    unit.ToggleInterface(true);
    unit.ToggleInterface(true);

    EXPECT_EQ(creation_count_, 1U);
}

TEST_F(ServiceTogglerImplTest, ServiceIsNotCreatedWhenDisabled)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("Description", "This test verifies service is not created as long as calibration is disabled");

    ServiceTogglerImpl unit{MakeCreator()};

    unit.ToggleInterface(false);

    EXPECT_EQ(creation_count_, 0U);
}

TEST_F(ServiceTogglerImplTest, ServiceIsStartedAgainWithoutRecreationWhenReEnabled)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("Description",
                   "This test verifies the same service is started again when enabled after having been stopped");

    ServiceTogglerImpl unit{MakeCreator()};
    unit.ToggleInterface(true);

    // The second Stop() comes from the toggler's destruction while enabled.
    EXPECT_CALL(*service_mock_, Stop()).Times(2);
    EXPECT_CALL(*service_mock_, Start()).WillOnce(::testing::Return(score::Result<void>{}));

    unit.ToggleInterface(false);
    unit.ToggleInterface(true);

    EXPECT_EQ(creation_count_, 1U);
}

TEST_F(ServiceTogglerImplTest, ServiceStartIsRetriedAfterRestartFailure)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("Description",
                   "This test verifies service start is retried when restarting failed on a previous enable");

    ServiceTogglerImpl unit{MakeCreator()};
    unit.ToggleInterface(true);

    EXPECT_CALL(*service_mock_, Stop()).Times(2);
    EXPECT_CALL(*service_mock_, Start())
        .WillOnce(::testing::Return(
            score::MakeUnexpected<void>(score::result::Error{score::result::ErrorCode{42}, kFakeErrorDomain, ""})))
        .WillOnce(::testing::Return(score::Result<void>{}));

    unit.ToggleInterface(false);
    unit.ToggleInterface(true);
    unit.ToggleInterface(true);

    EXPECT_EQ(creation_count_, 1U);
}

TEST_F(ServiceTogglerImplTest, ServiceCreationFailsWhenContainerIsEmpty)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("Description",
                   "This test verifies enabling fails when the creator returns a container without service");

    ServiceTogglerImpl unit{[this]() -> std::unique_ptr<score::mw::service::ProvidedServicesContainer> {
        ++creation_count_;
        return std::make_unique<score::mw::service::ProvidedServicesContainer>();
    }};

    unit.ToggleInterface(true);
    unit.ToggleInterface(true);

    EXPECT_EQ(creation_count_, 2U);
}

TEST_F(ServiceTogglerImplTest, ServiceCreationIsRetriedAfterFailure)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "20540927, 20540962");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("Description", "This test verifies service creation is retried when it failed on a previous enable");

    creation_fails_ = true;
    ServiceTogglerImpl unit{MakeCreator()};

    unit.ToggleInterface(true);
    creation_fails_ = false;
    unit.ToggleInterface(true);

    EXPECT_EQ(creation_count_, 2U);
}

}  // namespace test
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
