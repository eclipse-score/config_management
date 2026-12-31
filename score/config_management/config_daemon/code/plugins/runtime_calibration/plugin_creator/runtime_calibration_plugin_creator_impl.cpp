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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/plugin_creator/runtime_calibration_plugin_creator_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/details/runtime_calibration_plugin_impl.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/details/factory_impl.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory/details/project_factory_impl.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

using ::score::config_management::config_daemon::IPlugin;

std::shared_ptr<IPlugin> RuntimeCalibrationPluginCreatorImpl::CreatePlugin()
{
    auto runtime_calibration_plugin_factory = std::make_unique<FactoryImpl>(std::make_unique<ProjectFactoryImpl>());
    return std::make_shared<RuntimeCalibrationPluginImpl>(std::move(runtime_calibration_plugin_factory));
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
