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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_FACTORY_MOCK_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_FACTORY_MOCK_H

#include "score/config_management/calibration_server/code/factory/i_factory.h"

#include <gmock/gmock.h>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class FactoryMock final : public IFactory
{
  public:
    FactoryMock() = default;
    ~FactoryMock() override = default;
    FactoryMock(FactoryMock&&) = delete;
    FactoryMock(const FactoryMock&) = delete;

    FactoryMock& operator=(FactoryMock&&) & = delete;
    FactoryMock& operator=(const FactoryMock&) & = delete;

    MOCK_METHOD(score::Result<ConfigCalibrationProxyNeeds>, CreateConfigCalibrationProxy, (), (noexcept, override));
    MOCK_METHOD(score::cpp::pmr::unique_ptr<config_provider::ConfigProvider>,
                CreateConfigProvider,
                (const score::cpp::stop_token& token),
                (noexcept, override));
    MOCK_METHOD(std::unique_ptr<IRestController>,
                CreateRestController,
                (std::unique_ptr<IRequestHandler> request_handler, std::uint16_t port),
                (noexcept, override));
    MOCK_METHOD(std::unique_ptr<IRequestHandler>,
                CreateRequestHandler,
                (std::unique_ptr<IConfigCalibrationProxy> config_calibration,
                 score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider,
                 std::string parameter_set_suffix),
                (noexcept, override));
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_FACTORY_FACTORY_MOCK_H
