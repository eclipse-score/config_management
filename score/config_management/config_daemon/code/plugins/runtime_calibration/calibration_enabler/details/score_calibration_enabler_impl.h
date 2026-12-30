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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_ENABLER_DETAILS_SCORE_CALIBRATION_ENABLER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_ENABLER_DETAILS_SCORE_CALIBRATION_ENABLER_IMPL_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler/calibration_enabler.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class ScoreCalibrationEnablerImpl final : public CalibrationEnabler
{
  public:
    ScoreCalibrationEnablerImpl() = default;
    void SetCalibrationEnabledCallback(score::cpp::callback<void(bool)> calibration_enabled_callback) override;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_ENABLER_DETAILS_SCORE_CALIBRATION_ENABLER_IMPL_H
