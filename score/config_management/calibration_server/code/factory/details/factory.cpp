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

#include "score/config_management/calibration_server/code/factory/details/factory.h"

#include "score/config_management/calibration_server/code/proxies/details/config_calibration/config_calibration_proxy_impl.h"
#include "score/config_management/calibration_server/code/request_handler/details/request_handler_impl.h"
#include "score/config_management/calibration_server/code/rest_controller/details/rest_controller_impl.h"
#include "score/config_management/config_provider/code/config_provider/factory/factory_mw_com.h"
#include "score/config_management/config_provider/code/config_provider/factory/semi_dynamic_single_instantiation_strategy.h"
#include "score/config_management/lib/parameter_set_json_serializer/details/parameter_set_json_serializer_impl.h"
#include "score/mw/service/proxy_needs_factory.h"

#include "score/json/json_parser.h"

#include <score/optional.hpp>

#include <limits>
#include <utility>

namespace score::config_management::calibration_server
{
namespace
{

class ConfigCalibrationProxyPort
{
  public:
    constexpr static auto Get()
    {
        return "CalibrationServer/CalibrationServer_RootSwc/ConfigCalibrationRPort";
    }
};

class InternalConfigProviderRPort
{
  public:
    constexpr static auto Get()
    {
        return "CalibrationServer/CalibrationServer_RootSwc/InternalConfigProviderRPort";
    }
};

}  // namespace

Factory::Factory(std::shared_ptr<score::json::IJsonParser> json_parser, std::string report_path)
    : report_path_{std::move(report_path)}, json_parser_{std::move(json_parser)}
{
}

score::Result<ConfigCalibrationProxyNeeds> Factory::CreateConfigCalibrationProxy() noexcept
{
    const auto result = score::config_management::config_provider::BufferSizeReport::GetMaxBufferSizeInfo(
        score::cpp::nullopt, score::cpp::pmr::get_default_resource(), json_parser_, report_path_);
    if (!result.has_value())
    {
        return score::Unexpected{result.error()};
    }
    const auto sizing = result.value();
    // One null-terminator byte per string argument (name and payload) as SHM allocation safety margin.
    constexpr std::size_t kExtraBytes{2U};
    const auto maximum = std::numeric_limits<std::size_t>::max();
    if (sizing.max_name_length == 0U || sizing.max_payload_size == 0U ||
        sizing.max_name_length > maximum - kExtraBytes ||
        sizing.max_payload_size > maximum - kExtraBytes - sizing.max_name_length)
    {
        return score::Unexpected{MakeError(CalibrationServerError::kInvalidInput)};
    }
    using Strategy = config_provider::SemiDynamicSingleInstantiationStrategy<
        IConfigCalibrationProxy,
        ConfigCalibrationProxyImpl,
        ConfigCalibrationProxyImpl::ProxyType,
        ConfigCalibrationProxyPort,
        score::config_management::config_provider::AdditionalShmSizing>;
    return mw::service::ProxyNeedsFactory<ConfigCalibrationProxyNeeds>::Create(
        Strategy{sizing.max_payload_size + sizing.max_name_length + kExtraBytes, sizing});
}

score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> Factory::CreateConfigProvider(
    const score::cpp::stop_token& token) noexcept
{
    config_provider::ConfigProviderFactory config_provider_factory;
    return config_provider_factory.Create<InternalConfigProviderRPort>(
        token, std::chrono::milliseconds(10000U), score::cpp::nullopt, std::chrono::milliseconds(1000U));
}

std::unique_ptr<IRestController> Factory::CreateRestController(std::unique_ptr<IRequestHandler> request_handler,
                                                               std::uint16_t port) noexcept
{
    return std::make_unique<RestController>(std::move(request_handler), port);
}

std::unique_ptr<IRequestHandler> Factory::CreateRequestHandler(
    std::unique_ptr<IConfigCalibrationProxy> config_calibration,
    score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider,
    std::string parameter_set_suffix) noexcept
{
    return std::make_unique<RequestHandler>(std::move(config_calibration),
                                            std::move(config_provider),
                                            std::move(parameter_set_suffix),
                                            std::make_unique<config_management::ParameterSetJsonSerializerImpl>());
}

}  // namespace score::config_management::calibration_server
