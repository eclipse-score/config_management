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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_UPDATE_OBSERVER_DETAILS_SCORE_CALIBRATION_UPDATE_OBSERVER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_UPDATE_OBSERVER_DETAILS_SCORE_CALIBRATION_UPDATE_OBSERVER_IMPL_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/calibration_update_observer.h"

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{
class ScoreCalibrationUpdateObserverImpl : public CalibrationUpdateObserver
{
  public:
    explicit ScoreCalibrationUpdateObserverImpl() noexcept;
    ScoreCalibrationUpdateObserverImpl(ScoreCalibrationUpdateObserverImpl&&) noexcept = delete;
    ScoreCalibrationUpdateObserverImpl(const ScoreCalibrationUpdateObserverImpl&) noexcept = delete;
    ScoreCalibrationUpdateObserverImpl& operator=(ScoreCalibrationUpdateObserverImpl&&) noexcept = delete;
    ScoreCalibrationUpdateObserverImpl& operator=(const ScoreCalibrationUpdateObserverImpl&) noexcept = delete;
    virtual ~ScoreCalibrationUpdateObserverImpl() noexcept = default;

    bool ReportParameterUpdate() noexcept override;
};
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_CALIBRATION_UPDATE_OBSERVER_DETAILS_SCORE_CALIBRATION_UPDATE_OBSERVER_IMPL_H
