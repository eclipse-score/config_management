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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_REQUEST_HANDLER_MOCK_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_REQUEST_HANDLER_MOCK_H

#include "score/config_management/calibration_server/code/request_handler/i_request_handler.h"

#include <gmock/gmock.h>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class RequestHandlerMock final : public IRequestHandler
{
  public:
    RequestHandlerMock() = default;
    ~RequestHandlerMock() = default;
    RequestHandlerMock(RequestHandlerMock&&) noexcept = delete;
    RequestHandlerMock(const RequestHandlerMock&) noexcept = delete;
    RequestHandlerMock& operator=(RequestHandlerMock&&) noexcept = delete;
    RequestHandlerMock& operator=(const RequestHandlerMock&) noexcept = delete;

    MOCK_METHOD(score::Result<void>,
                HandlePutParameterValue,
                (const std::string& calibration_parameter_set_name,
                 const std::string& parameter_name,
                 const std::string& value),
                (noexcept, override));
    MOCK_METHOD(score::Result<std::string>,
                HandleGetParameterGroupValues,
                (const std::string& calibration_parameter_set_name),
                (noexcept, override));
    MOCK_METHOD(score::Result<void>,
                HandlePutParameterGroupsValues,
                (const std::string& calibration_parameter_set_name, const std::string& value),
                (noexcept, override));
    MOCK_METHOD(score::Result<std::string>,
                HandleGetParameterValue,
                (const std::string& calibration_parameter_set_name, const std::string& parameter_name),
                (noexcept, override));
    MOCK_METHOD(score::Result<std::string>, HandleGetDeclarations, (), (noexcept, override));
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_REQUEST_HANDLER_MOCK_H
