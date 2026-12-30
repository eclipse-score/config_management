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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_UPDATE_OBSERVER_CALIBRATION_UPDATE_OBSERVER_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_UPDATE_OBSERVER_CALIBRATION_UPDATE_OBSERVER_H

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class CalibrationUpdateObserver
{
  public:
    CalibrationUpdateObserver() noexcept = default;
    CalibrationUpdateObserver(CalibrationUpdateObserver&&) noexcept = delete;
    CalibrationUpdateObserver(const CalibrationUpdateObserver&) noexcept = delete;
    CalibrationUpdateObserver& operator=(CalibrationUpdateObserver&&) noexcept = delete;
    CalibrationUpdateObserver& operator=(const CalibrationUpdateObserver&) noexcept = delete;
    virtual ~CalibrationUpdateObserver() noexcept = default;

    virtual bool ReportParameterUpdate() noexcept = 0;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_UPDATE_OBSERVER_CALIBRATION_UPDATE_OBSERVER_H
