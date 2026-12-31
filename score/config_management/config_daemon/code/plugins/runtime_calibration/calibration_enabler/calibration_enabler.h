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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_ENABLER_CALIBRATION_ENABLER_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_ENABLER_CALIBRATION_ENABLER_H

#include <score/callback.hpp>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class CalibrationEnabler
{
  public:
    CalibrationEnabler() = default;
    virtual ~CalibrationEnabler() noexcept = default;

    CalibrationEnabler(const CalibrationEnabler&) = delete;
    CalibrationEnabler(CalibrationEnabler&&) = delete;
    CalibrationEnabler& operator=(const CalibrationEnabler&) = delete;
    CalibrationEnabler& operator=(CalibrationEnabler&&) = delete;

    virtual void SetCalibrationEnabledCallback(score::cpp::callback<void(bool)> calibration_enabled_callback) = 0;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_ENABLER_CALIBRATION_ENABLER_H
