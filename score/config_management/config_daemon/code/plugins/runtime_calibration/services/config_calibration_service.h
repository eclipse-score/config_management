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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_reactor.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_skeleton.h"
#include "score/config_management/lib/mw_com_types/config_calibration_type.h"
#include "score/mw/service/managed_service.h"

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class ConfigCalibrationService final : public mw::service::ManagedService
{
  public:
    ConfigCalibrationService(ConfigCalibrationSkeleton&& skeleton,
                             std::shared_ptr<ConfigCalibrationServiceReactor> config_calibration_service_reactor);
    ~ConfigCalibrationService() noexcept override;

    score::Result<void> Start() override;
    void Stop() noexcept override;

  private:
    void UpdateParameterSet(config_management::mw_com_types::UpdateParameterSetResult& result,
                            const config_management::mw_com_types::ParameterSetName& parameter_set_name,
                            const config_management::mw_com_types::ParameterSetPayload& parameter_set) noexcept;

    std::shared_ptr<ConfigCalibrationServiceReactor> config_calibration_service_reactor_;
    ConfigCalibrationSkeleton skeleton_;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_H
