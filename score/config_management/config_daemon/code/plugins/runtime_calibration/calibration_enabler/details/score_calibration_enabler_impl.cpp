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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler/details/score_calibration_enabler_impl.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

void ScoreCalibrationEnablerImpl::SetCalibrationEnabledCallback(score::cpp::callback<void(bool)> calibration_enabled_callback)
{
    if (calibration_enabled_callback != nullptr)
    {
        calibration_enabled_callback(true);
    }
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
