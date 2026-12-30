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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/config_calibration_service.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include <score/assert.hpp>

#include <cstring>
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

namespace
{
config_management::mw_com_types::UpdateParameterSetResult ConvertErrorTypeToUpdateParameterSetResult(
    const score::result::Error& error)
{
    switch (*error)
    {
        case static_cast<score::result::ErrorCode>(UpdateParameterSetError::kParsingError):
            return config_management::mw_com_types::UpdateParameterSetResult::kParsingError;
        case static_cast<score::result::ErrorCode>(UpdateParameterSetError::kParameterSetNotFound):
            return config_management::mw_com_types::UpdateParameterSetResult::kParameterSetNotFound;
        case static_cast<score::result::ErrorCode>(UpdateParameterSetError::kParametersNotFound):
            return config_management::mw_com_types::UpdateParameterSetResult::kParametersNotFound;
        case static_cast<score::result::ErrorCode>(UpdateParameterSetError::kSendLastUpdatedParameterSetFailed):
            return config_management::mw_com_types::UpdateParameterSetResult::kSendLastUpdatedParameterSetFailed;
        case static_cast<score::result::ErrorCode>(UpdateParameterSetError::kParameterSetNotCalibratable):
            return config_management::mw_com_types::UpdateParameterSetResult::kParameterSetNotCalibratable;
        default:
            return config_management::mw_com_types::UpdateParameterSetResult::kUnknownError;
    }
}

template <typename Array>
std::string ToString(const Array& value)
{
    std::string result(value.size(), '\0');
    if (!result.empty())
    {
        std::memcpy(result.data(), value.Data(), value.size());
    }
    return result;
}

}  // namespace

ConfigCalibrationService::ConfigCalibrationService(
    ConfigCalibrationSkeleton&& skeleton,
    std::shared_ptr<ConfigCalibrationServiceReactor> config_calibration_service_reactor)
    : config_calibration_service_reactor_{std::move(config_calibration_service_reactor)}, skeleton_{std::move(skeleton)}
{
    SCORE_LANGUAGE_FUTURECPP_PRECONDITION_PRD_MESSAGE(config_calibration_service_reactor_ != nullptr,
                                 "ConfigCalibrationService constructed with nullptr reactor");
}

ConfigCalibrationService::~ConfigCalibrationService() noexcept
{
    Stop();
}

score::Result<void> ConfigCalibrationService::Start()
{
    const auto register_handler_result = skeleton_.update_parameter_set.RegisterHandler(
        [this](config_management::mw_com_types::UpdateParameterSetResult& result,
               const config_management::mw_com_types::ParameterSetName& parameter_set_name,
               const config_management::mw_com_types::ParameterSetPayload& parameter_set) {
            UpdateParameterSet(result, parameter_set_name, parameter_set);
        });
    if (!register_handler_result.has_value())
    {
        return register_handler_result;
    }
    return skeleton_.OfferService();
}

void ConfigCalibrationService::Stop() noexcept
{
    skeleton_.StopOfferService();
}

void ConfigCalibrationService::UpdateParameterSet(
    config_management::mw_com_types::UpdateParameterSetResult& result,
    const config_management::mw_com_types::ParameterSetName& parameter_set_name,
    const config_management::mw_com_types::ParameterSetPayload& parameter_set) noexcept
{
    const auto parameter_set_name_string = ToString(parameter_set_name);
    const auto parameter_set_string = ToString(parameter_set);
    const auto update_result = config_calibration_service_reactor_->UpdateParameterSet(
        score::cpp::string_view{parameter_set_name_string.data(), parameter_set_name_string.size()},
        score::cpp::string_view{parameter_set_string.data(), parameter_set_string.size()});
    result = update_result.has_value() ? config_management::mw_com_types::UpdateParameterSetResult::kOk
                                       : ConvertErrorTypeToUpdateParameterSetResult(update_result.error());
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
