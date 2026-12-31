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

#include <gtest/gtest.h>

namespace score
{
namespace config_management
{
namespace calibration_server
{

void TestMessage(CalibrationServerError error, const char* message)
{
    EXPECT_EQ(MakeError(error).Message(), message);
}

TEST(CalibrationServerError, CanConvertToString)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Description", "Verifies that MakeError method will create error with correct code and message");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");

    TestMessage(CalibrationServerError::kDeclarationFileMalformed, "Declaration file is malformed");
    TestMessage(CalibrationServerError::kTimedOut, "The operation timed out");
    TestMessage(CalibrationServerError::kMiddlewareError, "An error occurred in the middleware");
    TestMessage(CalibrationServerError::kParameterSetNotFound, "Parameter set not found");
    TestMessage(CalibrationServerError::kParameterNotFound, "Parameter not found");
    TestMessage(CalibrationServerError::kInvalidInput, "The input data is invalid");
    TestMessage(CalibrationServerError::kInputParameterOutOfRange, "Input parameter is out of range");
    TestMessage(CalibrationServerError::kParameterDeclarationInvalidFormat,
                "Parameter decalaration file has invalid format");
    TestMessage(CalibrationServerError::kInputParameterWrongDataType, "Input parameter has wrong data type");
    TestMessage(CalibrationServerError::kInputParameterWrongDimensions, "Input parameter has dimenions type");
    TestMessage(static_cast<CalibrationServerError>(0xff), "Unknown Error!");
    TestMessage(static_cast<CalibrationServerError>(-1), "Unknown Error!");
}

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
