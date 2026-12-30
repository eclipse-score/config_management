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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_REST_CONTROLLER_MOCK_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_REST_CONTROLLER_MOCK_H

#include "score/config_management/calibration_server/code/rest_controller/i_rest_controller.h"

#include <gmock/gmock.h>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class RestControllerMock final : public IRestController
{
  public:
    RestControllerMock() = default;
    virtual ~RestControllerMock() noexcept = default;
    RestControllerMock(RestControllerMock&&) noexcept = delete;
    RestControllerMock(const RestControllerMock&) noexcept = delete;
    RestControllerMock& operator=(RestControllerMock&&) noexcept = delete;
    RestControllerMock& operator=(const RestControllerMock&) noexcept = delete;

    MOCK_METHOD(void, Initialize, (), (noexcept, override));
    MOCK_METHOD(void, Run, (), (override));
    MOCK_METHOD(void, Deinitialize, (), (noexcept, override));
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_REST_CONTROLLER_MOCK_H
