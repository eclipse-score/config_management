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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/details/runtime_calibration_plugin_impl.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/plugin_creator/runtime_calibration_plugin_creator_impl.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <memory>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{
namespace test
{

class RuntimeCalibrationPluginCreatorImplFixture : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        runtime_calibration_plugin_creator_ = std::make_unique<RuntimeCalibrationPluginCreatorImpl>();
    }

    void TearDown() override {}

    std::unique_ptr<RuntimeCalibrationPluginCreatorImpl> runtime_calibration_plugin_creator_;
};

TEST_F(RuntimeCalibrationPluginCreatorImplFixture, RuntimeCalibrationPluginCreatorCreatePlugin)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Interface test");
    RecordProperty(
        "Verifies",
        "::score::config_management::config_daemon::runtime_calibration::RuntimeCalibrationPluginCreator::CreatePlugin()");
    RecordProperty("Description", "This test ensures that CreatePlugin would return RuntimeCalibrationPlugin");

    auto plugin = runtime_calibration_plugin_creator_->CreatePlugin();
    EXPECT_NE(plugin, nullptr);
    auto runtime_calibration = std::dynamic_pointer_cast<RuntimeCalibrationPluginImpl>(plugin);
    EXPECT_NE(runtime_calibration, nullptr);
}

}  // namespace test
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
