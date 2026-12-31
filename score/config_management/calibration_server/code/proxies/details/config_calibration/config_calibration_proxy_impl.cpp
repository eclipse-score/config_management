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

#include "score/config_management/calibration_server/code/proxies/details/config_calibration/config_calibration_proxy_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include "score/mw/log/logging.h"

#include <score/assert.hpp>

#include <cstdint>
#include <string_view>
#include <utility>

namespace score::config_management::calibration_server
{
namespace
{

using config_daemon::runtime_calibration::UpdateParameterSetError;
using config_management::mw_com_types::UpdateParameterSetResult;

score::Result<void> ConvertResult(const UpdateParameterSetResult result)
{
    switch (result)
    {
        case UpdateParameterSetResult::kOk:
            return {};
        case UpdateParameterSetResult::kParsingError:
            return score::Unexpected{MakeError(UpdateParameterSetError::kParsingError)};
        case UpdateParameterSetResult::kParameterSetNotFound:
            return score::Unexpected{MakeError(UpdateParameterSetError::kParameterSetNotFound)};
        case UpdateParameterSetResult::kParametersNotFound:
            return score::Unexpected{MakeError(UpdateParameterSetError::kParametersNotFound)};
        case UpdateParameterSetResult::kSendLastUpdatedParameterSetFailed:
            return score::Unexpected{MakeError(UpdateParameterSetError::kSendLastUpdatedParameterSetFailed)};
        case UpdateParameterSetResult::kParameterSetNotCalibratable:
            return score::Unexpected{MakeError(UpdateParameterSetError::kParameterSetNotCalibratable)};
        case UpdateParameterSetResult::kUnknownError:
        default:
            return score::Unexpected{MakeError(UpdateParameterSetError::kUnknownError)};
    }
}

template <typename Buffer>
bool FillBuffer(Buffer& buffer, const std::string_view value, const std::size_t capacity)
{
    if (buffer.Capacity() == 0U)
    {
        buffer.ReserveOnce(capacity);
    }
    else
    {
        buffer.Clear();
    }
    if (value.size() > buffer.Capacity())
    {
        return false;
    }
    for (const auto character : value)
    {
        buffer.emplace_back(static_cast<std::uint8_t>(character));
    }
    return true;
}

}  // namespace

ConfigCalibrationProxyImpl::ConfigCalibrationProxyImpl(
    std::unique_ptr<ProxyType> proxy,
    const score::config_management::config_provider::AdditionalShmSizing sizing)
    : proxy_{std::move(proxy)}, sizing_{sizing}
{
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD(proxy_ != nullptr);
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD(sizing_.max_name_length != 0U && sizing_.max_payload_size != 0U);
}

score::Result<void> ConfigCalibrationProxyImpl::UpdateParameterSet(const std::string& set_name,
                                                                   const std::string& parameter_set) noexcept
{
    if (set_name.size() > sizing_.max_name_length || parameter_set.size() > sizing_.max_payload_size)
    {
        score::mw::log::LogError() << "ConfigCalibrationProxyImpl::" << __func__ << ": '" << set_name
                                   << "' exceeds buffer sizes: name " << set_name.size() << "/"
                                   << sizing_.max_name_length << ", payload " << parameter_set.size() << "/"
                                   << sizing_.max_payload_size;
        return score::Unexpected{MakeError(CalibrationServerError::kInvalidInput)};
    }

    const std::lock_guard<std::mutex> lock{mutex_};
    auto arguments = proxy_->update_parameter_set.Allocate();
    if (!arguments.has_value())
    {
        score::mw::log::LogError() << "ConfigCalibrationProxyImpl::" << __func__
                                   << ": Could not allocate method arguments: " << arguments.error();
        return score::Unexpected{MakeError(CalibrationServerError::kMiddlewareError)};
    }

    auto& [name_buffer, payload_buffer] = arguments.value();
    if (!FillBuffer(*name_buffer, set_name, sizing_.max_name_length) ||
        !FillBuffer(*payload_buffer, parameter_set, sizing_.max_payload_size))
    {
        score::mw::log::LogError() << "ConfigCalibrationProxyImpl::" << __func__ << ": '" << set_name
                                   << "' does not fit into the allocated method arguments";
        return score::Unexpected{MakeError(CalibrationServerError::kInvalidInput)};
    }
    auto result = proxy_->update_parameter_set(std::move(name_buffer), std::move(payload_buffer));
    if (!result.has_value())
    {
        score::mw::log::LogError() << "ConfigCalibrationProxyImpl::" << __func__
                                   << ": Calling update_parameter_set for '" << set_name
                                   << "' failed: " << result.error();
        return score::Unexpected{MakeError(CalibrationServerError::kMiddlewareError)};
    }
    return ConvertResult(*result.value());
}

}  // namespace score::config_management::calibration_server
