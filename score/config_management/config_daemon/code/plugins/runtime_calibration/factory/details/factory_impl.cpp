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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/details/service_toggler_impl.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_factory.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/details/config_calibration_service_reactor_impl.h"
namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

using ::score::config_management::config_daemon::LastUpdatedParameterSetSender;
using ::score::config_management::config_daemon::data_model::IParameterSetCollection;

FactoryImpl::FactoryImpl(std::unique_ptr<ProjectFactory> project_factory) noexcept
    : project_factory_{std::move(project_factory)}
{
}

std::unique_ptr<score::mw::service::ProvidedServicesContainer> FactoryImpl::CreateCalibrationService(
    const std::shared_ptr<IParameterSetCollection> parameter_data,
    LastUpdatedParameterSetSender last_updated_parameter_set_sender,
    const std::shared_ptr<CalibrationUpdateObserver> calibration_update_observer) const
{
    auto service_reactor = std::make_shared<ConfigCalibrationServiceReactorImpl>(
        std::move(parameter_data), std::move(last_updated_parameter_set_sender), calibration_update_observer);
    return CreateConfigCalibrationService(std::move(service_reactor));
}

std::shared_ptr<ServiceToggler> FactoryImpl::CreateServiceToggler(
    ConfigCalibrationServiceCreator calibration_service_creator) const
{
    return std::make_shared<ServiceTogglerImpl>(std::move(calibration_service_creator));
}

std::shared_ptr<CalibrationUpdateObserver> FactoryImpl::CreateCalibrationUpdateObserver() const
{
    if (project_factory_ != nullptr)
    {
        return project_factory_->CreateCalibrationUpdateObserver();
    }
    return nullptr;
}

std::unique_ptr<CalibrationEnabler> FactoryImpl::CreateCalibrationEnabler(score::cpp::stop_token stop_token) const
{
    if (project_factory_ != nullptr)
    {
        return project_factory_->CreateCalibrationEnabler(std::move(stop_token));
    }
    return nullptr;
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
