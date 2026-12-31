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

#include <gtest/gtest.h>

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

TEST(ScoreCalibrationEnablerImplTest, EnablesCalibrationForValidCallback)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::ScoreCalibrationEnablerImpl::"
                   "SetCalibrationEnabledCallback()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description",
                   "This test ensures SetCalibrationEnabledCallback() invokes a valid callback with true.");

    ScoreCalibrationEnablerImpl unit{};
    bool calibration_enabled{false};

    unit.SetCalibrationEnabledCallback([&calibration_enabled](bool enabled) noexcept {
        calibration_enabled = enabled;
    });

    EXPECT_TRUE(calibration_enabled);
}

TEST(ScoreCalibrationEnablerImplTest, IgnoresNullCallback)
{
    RecordProperty("Priority", "3");
    RecordProperty("ASIL", "B");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::config_daemon::runtime_calibration::ScoreCalibrationEnablerImpl::"
                   "SetCalibrationEnabledCallback()");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("Description", "This test ensures SetCalibrationEnabledCallback() ignores a null callback.");

    ScoreCalibrationEnablerImpl unit{};

    EXPECT_NO_THROW(unit.SetCalibrationEnabledCallback(nullptr));
}

}  // namespace test
}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
