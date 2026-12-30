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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_MOCK_FACTORY_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_MOCK_FACTORY_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/factory.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/service_toggler_mock.h"

#include <gmock/gmock.h>

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class MockFactory final : public Factory
{
  public:
    MOCK_METHOD(
        std::unique_ptr<score::mw::service::ProvidedServicesContainer>,
        CreateCalibrationService,
        (const std::shared_ptr<::score::config_management::config_daemon::data_model::IParameterSetCollection>
             parameter_data,
         ::score::config_management::config_daemon::LastUpdatedParameterSetSender last_updated_parameter_set_sender,
         const std::shared_ptr<CalibrationUpdateObserver> calibration_update_observer),
        (const, override));
    MOCK_METHOD(std::shared_ptr<ServiceToggler>,
                CreateServiceToggler,
                (ConfigCalibrationServiceCreator calibration_service_creator),
                (const, override));
    MOCK_METHOD(std::unique_ptr<CalibrationEnabler>,
                CreateCalibrationEnabler,
                (score::cpp::stop_token stop_token),
                (const, override));
    MOCK_METHOD(std::shared_ptr<CalibrationUpdateObserver>, CreateCalibrationUpdateObserver, (), (const, override));
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_MOCK_FACTORY_H
