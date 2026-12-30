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
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/details/score_calibration_update_observer_impl.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory/details/project_factory_impl.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

std::unique_ptr<CalibrationEnabler> ProjectFactoryImpl::CreateCalibrationEnabler(
    [[maybe_unused]] score::cpp::stop_token stop_token) const
{
    return std::make_unique<ScoreCalibrationEnablerImpl>();
}

std::shared_ptr<CalibrationUpdateObserver> ProjectFactoryImpl::CreateCalibrationUpdateObserver() const
{
    return std::make_shared<ScoreCalibrationUpdateObserverImpl>();
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
