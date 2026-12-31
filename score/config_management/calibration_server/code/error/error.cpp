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

#include "score/config_management/calibration_server/code/error/error.h"

#include "score/result/error_domain.h"

#include <score/utility.hpp>

namespace score
{
namespace config_management
{
namespace calibration_server
{

namespace
{

class CalibrationServerErrorDomain final : public score::result::ErrorDomain
{
  public:
    std::string_view MessageFor(const score::result::ErrorCode& code) const noexcept override
    {
        if ((code < score::cpp::to_underlying(CalibrationServerError::kDeclarationFileMalformed)) ||
            (code > score::cpp::to_underlying(CalibrationServerError::kMiddlewareError)))
        {
            return std::string_view{"Unknown Error!"};
        }

        std::string_view message;
        switch (static_cast<CalibrationServerError>(code))
        {
            case CalibrationServerError::kDeclarationFileMalformed:
                message = std::string_view{"Declaration file is malformed"};
                break;
            case CalibrationServerError::kInvalidInput:
                message = std::string_view{"The input data is invalid"};
                break;
            case CalibrationServerError::kTimedOut:
                message = std::string_view{"The operation timed out"};
                break;
            case CalibrationServerError::kParameterSetNotFound:
                message = std::string_view{"Parameter set not found"};
                break;
            case CalibrationServerError::kParameterNotFound:
                message = std::string_view{"Parameter not found"};
                break;
            case CalibrationServerError::kInputParameterOutOfRange:
                message = std::string_view{"Input parameter is out of range"};
                break;
            case CalibrationServerError::kParameterDeclarationInvalidFormat:
                message = std::string_view{"Parameter decalaration file has invalid format"};
                break;
            case CalibrationServerError::kInputParameterWrongDataType:
                message = std::string_view{"Input parameter has wrong data type"};
                break;
            case CalibrationServerError::kInputParameterWrongDimensions:
                message = std::string_view{"Input parameter has dimenions type"};
                break;
            case CalibrationServerError::kMiddlewareError:
                message = std::string_view{"An error occurred in the middleware"};
                break;
            // LCOV_EXCL_START (Reaching this default case is not possible as range is checked above.)
            default:
                message = std::string_view{"Unknown Error!"};
                break;
                // LCOV_EXCL_STOP
        }
        return message;
    }
};

constexpr CalibrationServerErrorDomain kErrorDomain;
}  // namespace

score::result::Error MakeError(const CalibrationServerError code, const std::string_view user_message) noexcept
{
    return {static_cast<score::result::ErrorCode>(code), kErrorDomain, user_message};
}

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
