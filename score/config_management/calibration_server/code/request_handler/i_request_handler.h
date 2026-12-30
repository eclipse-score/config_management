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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_I_REQUEST_HANDLER_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_I_REQUEST_HANDLER_H

#include "score/result/result.h"

#include <string>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class IRequestHandler
{
  public:
    IRequestHandler() = default;
    virtual ~IRequestHandler() noexcept = default;
    IRequestHandler(IRequestHandler&&) = delete;
    IRequestHandler(const IRequestHandler&) = delete;

    IRequestHandler& operator=(IRequestHandler&&) & = delete;
    IRequestHandler& operator=(const IRequestHandler&) & = delete;

    virtual score::Result<void> HandlePutParameterValue(const std::string& calibration_parameter_set_name,
                                                        const std::string& parameter_name,
                                                        const std::string& value) noexcept = 0;
    virtual score::Result<std::string> HandleGetParameterGroupValues(
        const std::string& calibration_parameter_set_name) noexcept = 0;
    virtual score::Result<void> HandlePutParameterGroupsValues(const std::string& calibration_parameter_set_name,
                                                               const std::string& value) noexcept = 0;
    virtual score::Result<std::string> HandleGetParameterValue(const std::string& calibration_parameter_set_name,
                                                               const std::string& parameter_name) noexcept = 0;
    virtual score::Result<std::string> HandleGetDeclarations() noexcept = 0;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_I_REQUEST_HANDLER_H
