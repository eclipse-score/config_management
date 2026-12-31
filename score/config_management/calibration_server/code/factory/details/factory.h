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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_DETAILS_FACTORY_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_DETAILS_FACTORY_H

#include "score/config_management/calibration_server/code/factory/i_factory.h"

#include "score/config_management/config_provider/code/config_provider/factory/buffer_size_report.h"
#include "score/json/i_json_parser.h"

#include <memory>
#include <string>

namespace score::config_management::calibration_server
{

class Factory final : public IFactory
{
  public:
    explicit Factory(std::shared_ptr<score::json::IJsonParser> json_parser,
                     std::string report_path = std::string{
                         score::config_management::config_provider::kDefaultBufferSizeReportPath});

    score::Result<ConfigCalibrationProxyNeeds> CreateConfigCalibrationProxy() noexcept override;
    score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> CreateConfigProvider(
        const score::cpp::stop_token& token) noexcept override;
    std::unique_ptr<IRestController> CreateRestController(std::unique_ptr<IRequestHandler> request_handler,
                                                          std::uint16_t port) noexcept override;
    std::unique_ptr<IRequestHandler> CreateRequestHandler(
        std::unique_ptr<IConfigCalibrationProxy> config_calibration,
        score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider,
        std::string parameter_set_suffix) noexcept override;

  private:
    std::string report_path_;
    std::shared_ptr<score::json::IJsonParser> json_parser_;
};

}  // namespace score::config_management::calibration_server

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_DETAILS_FACTORY_H
