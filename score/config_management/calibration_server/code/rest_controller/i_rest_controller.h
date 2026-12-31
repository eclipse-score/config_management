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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_I_REST_CONTROLLER_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_I_REST_CONTROLLER_H

namespace score
{
namespace config_management
{
namespace calibration_server
{

class IRestController
{
  public:
    IRestController() = default;
    virtual ~IRestController() noexcept = default;
    IRestController(IRestController&&) = delete;
    IRestController(const IRestController&) = delete;

    IRestController& operator=(IRestController&&) & = delete;
    IRestController& operator=(const IRestController&) & = delete;

    virtual void Initialize() noexcept = 0;
    virtual void Run() = 0;
    virtual void Deinitialize() noexcept = 0;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_I_REST_CONTROLLER_H
