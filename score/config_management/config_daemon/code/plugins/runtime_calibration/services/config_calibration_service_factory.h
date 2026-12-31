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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_FACTORY_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_FACTORY_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_reactor.h"
#include "score/mw/service/provided_services_container.h"

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

constexpr auto kConfigCalibrationServiceId = "ConfigDaemon/ConfigDaemon_RootSwc/ConfigCalibrationAppPPort";

std::unique_ptr<score::mw::service::ProvidedServicesContainer> CreateConfigCalibrationService(
    std::shared_ptr<ConfigCalibrationServiceReactor> service_reactor);

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_FACTORY_H
