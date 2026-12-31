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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/details/score_calibration_update_observer_impl.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{
ScoreCalibrationUpdateObserverImpl::ScoreCalibrationUpdateObserverImpl() noexcept = default;

bool ScoreCalibrationUpdateObserverImpl::ReportParameterUpdate() noexcept
{
    // Allows callers to notify that parameters were updated and receive a successful acknowledgment.
    return true;
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
