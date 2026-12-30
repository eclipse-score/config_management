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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_I_CONFIG_CALIBRATION_PROXY_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_I_CONFIG_CALIBRATION_PROXY_H

#include "score/config_management/calibration_server/code/error/error.h"

#include "score/config_management/config_provider/code/config_provider/factory/buffer_size_report.h"
#include "score/result/result.h"

#include <string>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class IConfigCalibrationProxy
{
  public:
    IConfigCalibrationProxy() = default;
    virtual ~IConfigCalibrationProxy() noexcept = default;
    IConfigCalibrationProxy(IConfigCalibrationProxy&&) = delete;
    IConfigCalibrationProxy(const IConfigCalibrationProxy&) = delete;

    IConfigCalibrationProxy& operator=(IConfigCalibrationProxy&&) & = delete;
    IConfigCalibrationProxy& operator=(const IConfigCalibrationProxy&) & = delete;

    virtual score::Result<void> UpdateParameterSet(const std::string& set_name,
                                                   const std::string& parameter_set) noexcept = 0;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_I_CONFIG_CALIBRATION_PROXY_H
