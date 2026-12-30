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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_REACTOR_MOCK_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_REACTOR_MOCK_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_reactor.h"

#include <gmock/gmock.h>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class ConfigCalibrationServiceReactorMock final : public ConfigCalibrationServiceReactor
{
  public:
    virtual ~ConfigCalibrationServiceReactorMock() = default;
    ConfigCalibrationServiceReactorMock() = default;
    ConfigCalibrationServiceReactorMock(ConfigCalibrationServiceReactorMock&&) noexcept = delete;
    ConfigCalibrationServiceReactorMock(const ConfigCalibrationServiceReactorMock&) noexcept = delete;
    ConfigCalibrationServiceReactorMock& operator=(ConfigCalibrationServiceReactorMock&&) noexcept = delete;
    ConfigCalibrationServiceReactorMock& operator=(const ConfigCalibrationServiceReactorMock&) noexcept = delete;

    MOCK_METHOD(score::Result<void>,
                UpdateParameterSet,
                (const score::cpp::string_view parameter_set_name, const score::cpp::string_view parameter_set),
                (noexcept, override));
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_REACTOR_MOCK_H
