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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_PROJECT_FACTORY_PROJECT_FACTORY_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_PROJECT_FACTORY_PROJECT_FACTORY_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_enabler/calibration_enabler.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/calibration_update_observer.h"

#include <score/stop_token.hpp>

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class ProjectFactory
{
  public:
    ProjectFactory() noexcept = default;
    virtual ~ProjectFactory() noexcept = default;

    ProjectFactory(const ProjectFactory&) = delete;
    ProjectFactory(ProjectFactory&&) = delete;
    ProjectFactory& operator=(const ProjectFactory&) = delete;
    ProjectFactory& operator=(ProjectFactory&&) = delete;

    virtual std::unique_ptr<CalibrationEnabler> CreateCalibrationEnabler(score::cpp::stop_token stop_token) const = 0;
    virtual std::shared_ptr<CalibrationUpdateObserver> CreateCalibrationUpdateObserver() const = 0;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_FACTORY_PROJECT_FACTORY_PROJECT_FACTORY_H
