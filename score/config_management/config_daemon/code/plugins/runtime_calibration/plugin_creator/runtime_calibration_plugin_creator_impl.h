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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_PLUGIN_CREATOR_RUNTIME_CALIBRATION_PLUGIN_CREATOR_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_PLUGIN_CREATOR_RUNTIME_CALIBRATION_PLUGIN_CREATOR_IMPL_H

#include "score/config_management/config_daemon/code/plugins/plugin_creator.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class RuntimeCalibrationPluginCreatorImpl final : public ::score::config_management::config_daemon::IPluginCreator
{
  public:
    RuntimeCalibrationPluginCreatorImpl() = default;
    ~RuntimeCalibrationPluginCreatorImpl() = default;

    std::shared_ptr<::score::config_management::config_daemon::IPlugin> CreatePlugin() override;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_PLUGIN_CREATOR_RUNTIME_CALIBRATION_PLUGIN_CREATOR_IMPL_H
