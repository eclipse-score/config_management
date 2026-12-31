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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_DETAILS_FACTORY_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_DETAILS_FACTORY_IMPL_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/calibration_update_observer.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/factory.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory/project_factory.h"

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{
class FactoryImpl : public Factory
{
  public:
    explicit FactoryImpl(std::unique_ptr<ProjectFactory> project_factory) noexcept;

    std::unique_ptr<score::mw::service::ProvidedServicesContainer> CreateCalibrationService(
        const std::shared_ptr<::score::config_management::config_daemon::data_model::IParameterSetCollection>
            parameter_data,
        ::score::config_management::config_daemon::LastUpdatedParameterSetSender last_updated_parameter_set_sender,
        const std::shared_ptr<CalibrationUpdateObserver> calibration_update_observer) const override;

    std::shared_ptr<ServiceToggler> CreateServiceToggler(
        ConfigCalibrationServiceCreator calibration_service_creator) const override;

    std::unique_ptr<CalibrationEnabler> CreateCalibrationEnabler(score::cpp::stop_token stop_token) const override;

    std::shared_ptr<CalibrationUpdateObserver> CreateCalibrationUpdateObserver() const override;

  private:
    std::unique_ptr<ProjectFactory> project_factory_;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_DETAILS_FACTORY_IMPL_H
