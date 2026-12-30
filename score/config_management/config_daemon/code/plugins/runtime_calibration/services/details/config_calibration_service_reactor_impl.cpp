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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/details/config_calibration_service_reactor_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include "score/config_management/config_daemon/code/data_model/error/error.h"
#include "score/mw/log/logging.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

using ::score::config_management::config_daemon::LastUpdatedParameterSetSender;
using ::score::config_management::config_daemon::ParameterSetQualifier;
using ::score::config_management::config_daemon::data_model::IParameterSetCollection;

using DataModelError = ::score::config_management::config_daemon::data_model::DataModelError;

ConfigCalibrationServiceReactorImpl::ConfigCalibrationServiceReactorImpl(
    const std::shared_ptr<IParameterSetCollection> parameter_data,
    LastUpdatedParameterSetSender last_updated_parameter_set_sender,
    const std::shared_ptr<CalibrationUpdateObserver> calibration_update_observer) noexcept
    : ConfigCalibrationServiceReactor(),
      parameter_data_(parameter_data),
      last_updated_parameter_set_sender_(std::move(last_updated_parameter_set_sender)),
      calibration_update_observer_(calibration_update_observer),
      dtc_already_set_to_failed_(false)
{
}

score::Result<void> ConfigCalibrationServiceReactorImpl::UpdateParameterSet(
    const score::cpp::string_view parameter_set_name,
    const score::cpp::string_view parameter_set) noexcept
{
    if (parameter_data_ == nullptr)
    {
        score::mw::log::LogError() << __func__ << "ParameterData is nullptr";
        return score::MakeUnexpected(UpdateParameterSetError::kUnknownError, "ParameterData is nullptr");
    }
    if (last_updated_parameter_set_sender_.empty())
    {
        score::mw::log::LogError() << __func__ << "LastUpdateParameterSender callback is empty";
        return score::MakeUnexpected(UpdateParameterSetError::kUnknownError,
                                     "LastUpdateParameterSender callback is empty");
    }
    if ((calibration_update_observer_ != nullptr) && (dtc_already_set_to_failed_ == false))
    {
        if (calibration_update_observer_->ReportParameterUpdate())
        {
            dtc_already_set_to_failed_ = true;
        }
        else
        {
            score::mw::log::LogError() << __func__ << "Failed to set calibration values changed primary dtc to Failed";
        }
    }

    auto set_qualifier_result =
        parameter_data_->SetParameterSetQualifier(parameter_set_name, ParameterSetQualifier::kModified);
    if (!set_qualifier_result.has_value())
    {
        score::mw::log::LogError() << __func__ << "failed to set parameter set qualifer to kModified for set"
                                   << parameter_set_name << ", with error:" << set_qualifier_result.error().Message();
        return score::Unexpected{set_qualifier_result.error()};
    }

    auto update_parameter_set_result = parameter_data_->UpdateParameterSet(parameter_set_name, parameter_set);
    if (!update_parameter_set_result.has_value())
    {
        score::mw::log::LogError() << __func__ << "Failed to update parameter set:" << parameter_set_name
                                   << "with error:" << update_parameter_set_result.error().UserMessage();
        return ConvertDataModelErrorToUpdateParameterSetError(update_parameter_set_result.error());
    }
    else if (!std::invoke(last_updated_parameter_set_sender_, parameter_set_name.data()))
    {
        score::mw::log::LogError() << __func__ << "Failed to update parameter set:" << parameter_set_name
                                   << "due to SendLastUpdatedParameterSet failed";
        return score::MakeUnexpected(UpdateParameterSetError::kSendLastUpdatedParameterSetFailed,
                                     "Failed to send last updated parameter set.");
    }

    return update_parameter_set_result;
}

score::Result<void> ConfigCalibrationServiceReactorImpl::ConvertDataModelErrorToUpdateParameterSetError(
    const score::result::Error& error)
{
    // This is false positive. The `return` statement in this case
    // clause unconditionally exits the function, making an additional `break` statement redundant.
    // coverity[autosar_cpp14_m6_4_3_violation]
    switch (*error)
    {
        // coverity[autosar_cpp14_m6_4_5_violation]
        case static_cast<score::result::ErrorCode>(DataModelError::kParsingError):
            return score::MakeUnexpected(UpdateParameterSetError::kParsingError, error.Message());
        // coverity[autosar_cpp14_m6_4_5_violation]
        case static_cast<score::result::ErrorCode>(DataModelError::kParameterSetNotFound):
            return score::MakeUnexpected(UpdateParameterSetError::kParameterSetNotFound, error.Message());
        // coverity[autosar_cpp14_m6_4_5_violation]
        case static_cast<score::result::ErrorCode>(DataModelError::kParametersNotFound):
            return score::MakeUnexpected(UpdateParameterSetError::kParametersNotFound, error.Message());
        // coverity[autosar_cpp14_m6_4_5_violation]
        case static_cast<score::result::ErrorCode>(DataModelError::kParameterSetNotCalibratable):
            return score::MakeUnexpected(UpdateParameterSetError::kParameterSetNotCalibratable, error.Message());
        // coverity[autosar_cpp14_m6_4_5_violation]
        default:
            return score::MakeUnexpected(UpdateParameterSetError::kUnknownError, "Unknown Error!");
    }
}
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
