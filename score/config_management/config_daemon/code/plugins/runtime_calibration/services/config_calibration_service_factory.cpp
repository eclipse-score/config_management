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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service_factory.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service.h"

#include <string>
#include <utility>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

std::unique_ptr<score::mw::service::ProvidedServicesContainer> CreateConfigCalibrationService(
    std::shared_ptr<ConfigCalibrationServiceReactor> service_reactor)
{
    auto instance_specifier_result =
        score::mw::com::InstanceSpecifier::Create(std::string{kConfigCalibrationServiceId});
    if (!instance_specifier_result.has_value())
    {
        return nullptr;
    }

    auto skeleton_result = ConfigCalibrationSkeleton::Create(std::move(instance_specifier_result).value());
    if (!skeleton_result.has_value())
    {
        return nullptr;
    }

    auto services = std::make_unique<score::mw::service::ProvidedServicesContainer>();
    const auto emplace_result = services->Emplace<ConfigCalibrationService>(
        "ConfigCalibrationService", std::move(skeleton_result).value(), std::move(service_reactor));
    return emplace_result.has_value() ? std::move(services) : nullptr;
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
