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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_SKELETON_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_SKELETON_H

#include "score/config_management/lib/mw_com_types/config_calibration_type.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

using ConfigCalibrationSkeleton = score::mw::com::AsSkeleton<config_management::ConfigCalibrationInterface>;

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_SKELETON_H
