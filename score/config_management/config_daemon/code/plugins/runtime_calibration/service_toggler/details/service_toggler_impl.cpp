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

#include "score/mw/log/logging.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

ServiceTogglerImpl::ServiceTogglerImpl(ConfigCalibrationServiceCreator calibration_service_creator) noexcept
    : ServiceToggler(),
      calibration_enabled_previous_{false},
      calibration_service_creator_{std::move(calibration_service_creator)},
      calibration_service_{nullptr}
{
}

ServiceTogglerImpl::~ServiceTogglerImpl() noexcept
{
    if (calibration_enabled_previous_)
    {
        calibration_service_->Stop();
    }
}

void ServiceTogglerImpl::ToggleInterface(const bool calibration_enabled) noexcept
{
    if (calibration_service_creator_ == nullptr)
    {
        score::mw::log::LogWarn() << __func__ << "Service Creator is not available";
        return;
    }

    if (calibration_enabled_previous_ == calibration_enabled)
    {
        score::mw::log::LogInfo() << __func__ << "Service is already enabled/disabled";
        return;
    }

    if (calibration_enabled == true)
    {
        score::mw::log::LogInfo() << __func__ << "Starting CalibrationService";
        if (calibration_service_ == nullptr)
        {
            // Emplace() in the creator already started the service, Extract() keeps it started.
            std::unique_ptr<mw::service::ManagedService> calibration_service{};
            if (auto services = calibration_service_creator_(); services != nullptr)
            {
                calibration_service = services->Extract<mw::service::ManagedService>();
            }
            if (calibration_service == nullptr)
            {
                score::mw::log::LogError() << __func__ << "Failed to create CalibrationService";
                return;
            }
            calibration_service_ = std::move(calibration_service);
        }
        else
        {
            const auto start_result = calibration_service_->Start();
            if (!start_result.has_value())
            {
                score::mw::log::LogError()
                    << __func__ << "Failed to restart CalibrationService:" << start_result.error();
                return;
            }
        }
    }
    else
    {
        score::mw::log::LogInfo() << __func__ << "Stopping CalibrationService";
        calibration_service_->Stop();
    }
    calibration_enabled_previous_ = calibration_enabled;
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
