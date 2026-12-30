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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_I_FACTORY_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_I_FACTORY_H

#include "score/config_management/calibration_server/code/proxies/i_config_calibration_proxy.h"
#include "score/config_management/calibration_server/code/request_handler/i_request_handler.h"
#include "score/config_management/calibration_server/code/rest_controller/i_rest_controller.h"
#include "score/config_management/config_provider/code/config_provider/config_provider.h"
#include "score/mw/service/proxy_needs.h"

#include <score/memory.hpp>
#include <score/stop_token.hpp>

#include <cstdint>
#include <memory>
#include <string>

namespace score
{
namespace config_management
{
namespace calibration_server
{

using ConfigCalibrationProxyNeeds = mw::service::ProxyNeeds<IConfigCalibrationProxy>;

class IFactory
{
  public:
    IFactory() = default;
    virtual ~IFactory() = default;
    IFactory(IFactory&&) = delete;
    IFactory(const IFactory&) = delete;

    IFactory& operator=(IFactory&&) & = delete;
    IFactory& operator=(const IFactory&) & = delete;

    virtual score::Result<ConfigCalibrationProxyNeeds> CreateConfigCalibrationProxy() noexcept = 0;
    virtual score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> CreateConfigProvider(
        const score::cpp::stop_token& token) noexcept = 0;
    virtual std::unique_ptr<IRestController> CreateRestController(std::unique_ptr<IRequestHandler> request_handler,
                                                                  std::uint16_t port) noexcept = 0;
    virtual std::unique_ptr<IRequestHandler> CreateRequestHandler(
        std::unique_ptr<IConfigCalibrationProxy> config_calibration,
        score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider,
        std::string parameter_set_suffix) noexcept = 0;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_I_FACTORY_H
