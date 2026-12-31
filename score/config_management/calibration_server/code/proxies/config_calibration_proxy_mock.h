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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_CONFIG_CALIBRATION_PROXY_MOCK_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_CONFIG_CALIBRATION_PROXY_MOCK_H

#include "score/config_management/calibration_server/code/proxies/i_config_calibration_proxy.h"

#include <gmock/gmock.h>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class ConfigCalibrationProxyMock final : public IConfigCalibrationProxy
{
  public:
    ConfigCalibrationProxyMock() = default;
    ~ConfigCalibrationProxyMock() = default;
    ConfigCalibrationProxyMock(ConfigCalibrationProxyMock&&) noexcept = delete;
    ConfigCalibrationProxyMock(const ConfigCalibrationProxyMock&) noexcept = delete;
    ConfigCalibrationProxyMock& operator=(ConfigCalibrationProxyMock&&) noexcept = delete;
    ConfigCalibrationProxyMock& operator=(const ConfigCalibrationProxyMock&) noexcept = delete;

    MOCK_METHOD(score::Result<void>,
                UpdateParameterSet,
                (const std::string& set_name, const std::string& parameter_set),
                (noexcept, override));
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_CONFIG_CALIBRATION_PROXY_MOCK_H
