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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_APP_CALIBRATION_SERVER_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_APP_CALIBRATION_SERVER_H

#include "score/config_management/calibration_server/code/factory/i_factory.h"
#include "score/config_management/calibration_server/code/proxies/i_config_calibration_proxy.h"
#include "score/config_management/calibration_server/code/rest_controller/i_rest_controller.h"
#include "score/mw/lifecycle/application.h"

#include "score/mw/log/logger.h"

#include <string>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class CalibrationServer final : public mw::lifecycle::Application
{
  public:
    explicit CalibrationServer(std::unique_ptr<IFactory> factory);
    ~CalibrationServer() = default;
    std::int32_t Initialize(const mw::lifecycle::ApplicationContext& context) override;
    std::int32_t Run(const score::cpp::stop_token& token) override;

  private:
    score::mw::log::Logger& logger_;
    std::unique_ptr<IFactory> factory_;
    std::unique_ptr<IRestController> rest_controller_;
    std::unique_ptr<IConfigCalibrationProxy> config_calibration_;
    std::string parameter_set_suffix_;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_APP_CALIBRATION_SERVER_H
