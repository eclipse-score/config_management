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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/details/runtime_calibration_plugin_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler/calibration_enabler_mock.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/calibration_update_observer_mock.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/error/error.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/mock_factory.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/service_toggler_mock.h"

#include "score/config_management/config_daemon/code/data_model/parameterset_collection_manager_mock.h"
#include "score/config_management/config_daemon/code/data_model/parameterset_collection_mock.h"
#include "score/config_management/config_daemon/code/initial_qualifier_container/initial_qualifier_container_mock.h"

#include "gmock/gmock.h"
#include "gtest/gtest.h"

#include <memory>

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

using ::score::config_management::config_daemon::InitialQualifierContainerMock;
using ::score::config_management::config_daemon::LastUpdatedParameterSetSender;
using ::score::config_management::config_daemon::data_model::IParameterSetCollection;
using ::score::config_management::config_daemon::data_model::ParameterSetCollectionManagerMock;
using ::score::config_management::config_daemon::data_model::ParameterSetCollectionMock;
using testing::_;
using testing::ByMove;
using testing::Invoke;
using testing::Return;

TEST(RuntimeCalibrationPluginImplTest, InitializeFailsForNullFactory)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Initialize()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Initialize() fails when the factory is null.");

    RuntimeCalibrationPluginImpl unit{nullptr};

    const auto result = unit.Initialize();

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), CalibrationError::kNullPtrFactoryError);
}

TEST(RuntimeCalibrationPluginImplTest, InitializeSucceedsForValidFactory)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Initialize()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Initialize() succeeds for a valid factory.");

    auto factory_mock = std::make_unique<MockFactory>();
    RuntimeCalibrationPluginImpl unit{std::move(factory_mock)};
    const auto result = unit.Initialize();

    EXPECT_TRUE(result.has_value());
}

TEST(RuntimeCalibrationPluginImplTest, RunFailsForNullCollectionManager)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Run()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Run() fails when the parameter set collection manager is null.");

    RuntimeCalibrationPluginImpl unit{std::make_unique<MockFactory>()};

    LastUpdatedParameterSetSender cbk_send_last_updated_parameter_set = [](const std::string_view) noexcept {
        return false;
    };
    InitialQualifierContainerMock initial_qualifier_container;

    score::cpp::stop_source stop_source;
    const auto result = unit.Run(nullptr,
                                 std::move(cbk_send_last_updated_parameter_set),
                                 initial_qualifier_container,
                                 stop_source.get_token(),
                                 nullptr);

    EXPECT_EQ(result, EXIT_FAILURE);
}

TEST(RuntimeCalibrationPluginImplTest, RunFailsWhenServiceTogglerCreationFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Run()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Run() fails when service toggler creation fails.");

    auto factory_mock = std::make_unique<MockFactory>();
    auto* factory_mock_ptr = factory_mock.get();
    auto calibration_update_observer_mock = std::make_shared<CalibrationUpdateObserverMock>();

    auto parameter_set_collection_manager = std::make_shared<ParameterSetCollectionManagerMock>();
    auto parameter_set_collection = std::make_shared<ParameterSetCollectionMock>();

    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationUpdateObserver())
        .WillOnce(Return(calibration_update_observer_mock));
    EXPECT_CALL(*parameter_set_collection_manager, GetParameterSetCollection())
        .WillOnce(Return(parameter_set_collection));
    EXPECT_CALL(*factory_mock_ptr, CreateServiceToggler(_)).WillOnce(Return(nullptr));

    RuntimeCalibrationPluginImpl unit{std::move(factory_mock)};
    ASSERT_TRUE(unit.Initialize().has_value());

    LastUpdatedParameterSetSender cbk_send_last_updated_parameter_set = [](const std::string_view) noexcept {
        return false;
    };
    InitialQualifierContainerMock initial_qualifier_container;
    score::cpp::stop_source stop_source;

    const auto result = unit.Run(parameter_set_collection_manager,
                                 std::move(cbk_send_last_updated_parameter_set),
                                 initial_qualifier_container,
                                 stop_source.get_token(),
                                 nullptr);

    EXPECT_EQ(result, EXIT_FAILURE);
}

TEST(RuntimeCalibrationPluginImplTest, RunFailsWhenCalibrationUpdateObserverCreationFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Run()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Run() fails when the calibration update observer is null.");

    auto factory_mock = std::make_unique<MockFactory>();
    auto* factory_mock_ptr = factory_mock.get();
    auto parameter_set_collection_manager = std::make_shared<ParameterSetCollectionManagerMock>();
    auto parameter_set_collection = std::make_shared<ParameterSetCollectionMock>();

    EXPECT_CALL(*parameter_set_collection_manager, GetParameterSetCollection())
        .WillOnce(Return(parameter_set_collection));
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationUpdateObserver()).WillOnce(Return(nullptr));

    RuntimeCalibrationPluginImpl unit{std::move(factory_mock)};
    ASSERT_TRUE(unit.Initialize().has_value());

    LastUpdatedParameterSetSender last_updated_parameter_set_sender = [](const std::string_view) noexcept {
        return false;
    };
    InitialQualifierContainerMock initial_qualifier_container;
    score::cpp::stop_source stop_source;

    const auto result = unit.Run(parameter_set_collection_manager,
                                 std::move(last_updated_parameter_set_sender),
                                 initial_qualifier_container,
                                 stop_source.get_token(),
                                 nullptr);

    EXPECT_EQ(result, EXIT_FAILURE);
}

TEST(RuntimeCalibrationPluginImplTest, RunFailsWhenCalibrationEnablerCreationFails)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Run()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Run() fails when the calibration enabler is null.");

    auto factory_mock = std::make_unique<MockFactory>();
    auto* factory_mock_ptr = factory_mock.get();
    auto calibration_update_observer = std::make_shared<CalibrationUpdateObserverMock>();
    auto parameter_set_collection_manager = std::make_shared<ParameterSetCollectionManagerMock>();
    auto parameter_set_collection = std::make_shared<ParameterSetCollectionMock>();
    auto service_toggler = std::make_shared<ServiceTogglerMock>();

    EXPECT_CALL(*parameter_set_collection_manager, GetParameterSetCollection())
        .WillOnce(Return(parameter_set_collection));
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationUpdateObserver()).WillOnce(Return(calibration_update_observer));
    EXPECT_CALL(*factory_mock_ptr, CreateServiceToggler(_)).WillOnce(Return(service_toggler));
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationEnabler(_))
        .WillOnce(Return(ByMove(std::unique_ptr<CalibrationEnabler>{})));

    RuntimeCalibrationPluginImpl unit{std::move(factory_mock)};
    ASSERT_TRUE(unit.Initialize().has_value());

    LastUpdatedParameterSetSender last_updated_parameter_set_sender = [](const std::string_view) noexcept {
        return false;
    };
    InitialQualifierContainerMock initial_qualifier_container;
    score::cpp::stop_source stop_source;

    const auto result = unit.Run(parameter_set_collection_manager,
                                 std::move(last_updated_parameter_set_sender),
                                 initial_qualifier_container,
                                 stop_source.get_token(),
                                 nullptr);

    EXPECT_EQ(result, EXIT_FAILURE);
}

TEST(RuntimeCalibrationPluginImplTest, RunSucceedsWhenServiceTogglerCreationSucceeds)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Run()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures Run() succeeds when service toggler creation succeeds.");

    auto factory_mock = std::make_unique<MockFactory>();
    auto* factory_mock_ptr = factory_mock.get();
    auto calibration_update_observer_mock = std::make_shared<CalibrationUpdateObserverMock>();

    auto parameter_set_collection_manager = std::make_shared<ParameterSetCollectionManagerMock>();
    auto parameter_set_collection = std::make_shared<ParameterSetCollectionMock>();
    auto service_toggler = std::make_shared<ServiceTogglerMock>();
    auto calibration_enabler = std::make_unique<CalibrationEnablerMock>();
    EXPECT_CALL(*service_toggler, ToggleInterface(true)).Times(1);
    EXPECT_CALL(*calibration_enabler, SetCalibrationEnabledCallback(_))
        .WillOnce(Invoke([](score::cpp::callback<void(bool)> callback) {
            callback(true);
        }));

    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationUpdateObserver())
        .WillOnce(Return(calibration_update_observer_mock));
    EXPECT_CALL(*parameter_set_collection_manager, GetParameterSetCollection())
        .WillOnce(Return(parameter_set_collection));
    EXPECT_CALL(*factory_mock_ptr, CreateServiceToggler(_)).WillOnce(Return(service_toggler));
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationEnabler(_))
        .WillOnce(Return(ByMove(std::move(calibration_enabler))));

    RuntimeCalibrationPluginImpl unit{std::move(factory_mock)};
    ASSERT_TRUE(unit.Initialize().has_value());

    LastUpdatedParameterSetSender cbk_send_last_updated_parameter_set = [](const std::string_view) noexcept {
        return false;
    };
    InitialQualifierContainerMock initial_qualifier_container;
    score::cpp::stop_source stop_source;

    const auto result = unit.Run(parameter_set_collection_manager,
                                 std::move(cbk_send_last_updated_parameter_set),
                                 initial_qualifier_container,
                                 stop_source.get_token(),
                                 nullptr);

    EXPECT_EQ(result, EXIT_SUCCESS);
}

TEST(RuntimeCalibrationPluginImplTest, RunCreatesCalibrationServiceOnlyThroughServiceToggler)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::Run()");
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("Description",
                   "This test ensures Run() does not create the calibration service, but hands the service toggler a "
                   "creator which creates it using the factory.");

    auto factory_mock = std::make_unique<MockFactory>();
    auto* factory_mock_ptr = factory_mock.get();
    auto calibration_update_observer_mock = std::make_shared<CalibrationUpdateObserverMock>();
    auto parameter_set_collection_manager = std::make_shared<ParameterSetCollectionManagerMock>();
    auto parameter_set_collection = std::make_shared<ParameterSetCollectionMock>();
    auto service_toggler = std::make_shared<ServiceTogglerMock>();

    ConfigCalibrationServiceCreator calibration_service_creator{};
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationUpdateObserver())
        .WillOnce(Return(calibration_update_observer_mock));
    EXPECT_CALL(*parameter_set_collection_manager, GetParameterSetCollection())
        .WillOnce(Return(parameter_set_collection));
    EXPECT_CALL(*factory_mock_ptr, CreateServiceToggler(_))
        .WillOnce(Invoke([&calibration_service_creator, service_toggler](ConfigCalibrationServiceCreator creator) {
            calibration_service_creator = std::move(creator);
            return service_toggler;
        }));
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationEnabler(_))
        .WillOnce(Return(ByMove(std::make_unique<CalibrationEnablerMock>())));
    EXPECT_CALL(*factory_mock_ptr, CreateCalibrationService(_, _, _)).Times(0);

    RuntimeCalibrationPluginImpl unit{std::move(factory_mock)};
    ASSERT_TRUE(unit.Initialize().has_value());

    LastUpdatedParameterSetSender cbk_send_last_updated_parameter_set = [](const std::string_view) noexcept {
        return true;
    };
    InitialQualifierContainerMock initial_qualifier_container;
    score::cpp::stop_source stop_source;

    ASSERT_EQ(unit.Run(parameter_set_collection_manager,
                       std::move(cbk_send_last_updated_parameter_set),
                       initial_qualifier_container,
                       stop_source.get_token(),
                       nullptr),
              EXIT_SUCCESS);
    testing::Mock::VerifyAndClearExpectations(factory_mock_ptr);
    ASSERT_FALSE(calibration_service_creator.empty());

    LastUpdatedParameterSetSender forwarded_sender{};
    EXPECT_CALL(
        *factory_mock_ptr,
        CreateCalibrationService(std::static_pointer_cast<IParameterSetCollection>(parameter_set_collection),
                                 _,
                                 std::static_pointer_cast<CalibrationUpdateObserver>(calibration_update_observer_mock)))
        .Times(2)
        .WillRepeatedly(Invoke([&forwarded_sender](auto&&, LastUpdatedParameterSetSender sender, auto&&) {
            forwarded_sender = std::move(sender);
            return std::make_unique<score::mw::service::ProvidedServicesContainer>();
        }));

    EXPECT_NE(calibration_service_creator(), nullptr);
    ASSERT_FALSE(forwarded_sender.empty());
    EXPECT_TRUE(forwarded_sender("parameter_set_name"));

    forwarded_sender = LastUpdatedParameterSetSender{};
    EXPECT_NE(calibration_service_creator(), nullptr);
    ASSERT_FALSE(forwarded_sender.empty());
    EXPECT_TRUE(forwarded_sender("parameter_set_name"));
}

TEST(RuntimeCalibrationPluginImplTest, ParameterSetCollectionUpdateStartSucceedsForRuntimeNoOp)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginImpl::"
                   "ParameterSetCollectionUpdateStart()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures ParameterSetCollectionUpdateStart() returns success as parameter-set update"
                   "handling is delegated to the calibration_loader plugin.");

    RuntimeCalibrationPluginImpl unit{nullptr};
    ParameterSetCollectionMock parameter_set_collection;

    const auto result = unit.ParameterSetCollectionUpdateStart(parameter_set_collection);

    EXPECT_TRUE(result.has_value());
}

TEST(RuntimeCalibrationPluginImplTest, DeinitializeCanBeCalled)
{
    RuntimeCalibrationPluginImpl unit{nullptr};

    EXPECT_NO_THROW(unit.Deinitialize());
}

}  // namespace test
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
