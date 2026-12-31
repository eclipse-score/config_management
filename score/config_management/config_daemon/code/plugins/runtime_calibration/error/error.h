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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_ERROR_ERROR_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_ERROR_ERROR_H

#include "score/result/error.h"
#include "score/result/error_code.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

/// @brief Represents all errors that can be returned by Calibration Plugin
enum class CalibrationError : score::result::ErrorCode
{
    kNullPtrFactoryError,
    kParameterDataError,
    kInitializationError
};

/// @brief ADL overload to fulfill design requirements from score/result
score::result::Error MakeError(const CalibrationError code, const std::string_view user_message = "") noexcept;

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_ERROR_ERROR_H
