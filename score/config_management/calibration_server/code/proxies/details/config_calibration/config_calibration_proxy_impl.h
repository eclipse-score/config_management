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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_CONFIG_CALIBRATION_PROXY_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_CONFIG_CALIBRATION_PROXY_IMPL_H

#include "score/config_management/calibration_server/code/proxies/details/config_calibration/config_calibration_proxy.h"
#include "score/config_management/calibration_server/code/proxies/i_config_calibration_proxy.h"

#include "score/config_management/config_provider/code/config_provider/factory/buffer_size_report.h"

#include <memory>
#include <mutex>

namespace score::config_management::calibration_server
{

class ConfigCalibrationProxyImpl final : public IConfigCalibrationProxy
{
  public:
    using ProxyType = ConfigCalibrationProxy;

    ConfigCalibrationProxyImpl(std::unique_ptr<ProxyType> proxy,
                               score::config_management::config_provider::AdditionalShmSizing sizing);

    score::Result<void> UpdateParameterSet(const std::string& set_name,
                                           const std::string& parameter_set) noexcept override;

  private:
    std::unique_ptr<ProxyType> proxy_;
    score::config_management::config_provider::AdditionalShmSizing sizing_;
    std::mutex mutex_;
};

}  // namespace score::config_management::calibration_server

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_CONFIG_CALIBRATION_PROXY_IMPL_H
