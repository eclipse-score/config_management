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

#include "score/config_management/calibration_server/code/factory/details/factory.h"

#include "score/config_management/calibration_server/code/error/error.h"
#include "score/config_management/calibration_server/code/proxies/config_calibration_proxy_mock.h"
#include "score/config_management/config_provider/code/config_provider/config_provider_mock.h"

#include "score/json/i_json_parser_mock.h"

#include <gtest/gtest.h>

#include <score/memory.hpp>

#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>

namespace score::config_management::calibration_server
{
namespace
{

score::json::Any MakeBufferSizeReport(score::json::Object mapping)
{
    score::json::Object root{};
    root["buffer_size_mapping"] = score::json::Any{std::move(mapping)};
    return score::json::Any{std::move(root)};
}

score::json::Any MakeBufferSizeReport()
{
    score::json::Object mapping{};
    mapping["TestSet"] = score::json::Any{std::uint64_t{256U}};
    return MakeBufferSizeReport(std::move(mapping));
}

class FactoryTest : public ::testing::Test
{
  protected:
    std::shared_ptr<score::json::IJsonParserMock> parser_{std::make_shared<score::json::IJsonParserMock>()};
    Factory unit_{parser_, "report.json"};
};

TEST_F(FactoryTest, MissingReportFailsBeforeDiscovery)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::Factory::CreateConfigCalibrationProxy()");
    RecordProperty("Description", "Verifies that a buffer report read failure is returned before service discovery.");

    EXPECT_CALL(*parser_, FromFile(std::string_view{"report.json"}))
        .WillOnce([](std::string_view) -> score::Result<score::json::Any> {
            return score::Unexpected{MakeError(CalibrationServerError::kMiddlewareError)};
        });
    EXPECT_FALSE(unit_.CreateConfigCalibrationProxy().has_value());
}

TEST_F(FactoryTest, ValidReportCreatesProxyNeedsAndRequestHandler)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::Factory::CreateConfigCalibrationProxy()");
    RecordProperty("Description", "Verifies that a valid report produces proxy needs and a RequestHandler.");

    EXPECT_CALL(*parser_, FromFile(std::string_view{"report.json"}))
        .WillOnce([](std::string_view) -> score::Result<score::json::Any> {
            return MakeBufferSizeReport();
        });
    auto needs = unit_.CreateConfigCalibrationProxy();
    ASSERT_TRUE(needs.has_value());
    auto proxy = std::make_unique<ConfigCalibrationProxyMock>();
    auto provider = score::cpp::pmr::make_unique<config_provider::ConfigProviderMock>(score::cpp::pmr::get_default_resource());
    EXPECT_NE(unit_.CreateRequestHandler(std::move(proxy), std::move(provider), ""), nullptr);
}

TEST_F(FactoryTest, ReportWithoutParameterSetsFailsWithInvalidInput)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of boundary values");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::Factory::CreateConfigCalibrationProxy()");
    RecordProperty("Description",
                   "Verifies that a report without parameter sets (maximum name length 0) is rejected with "
                   "kInvalidInput.");

    EXPECT_CALL(*parser_, FromFile(std::string_view{"report.json"}))
        .WillOnce([](std::string_view) -> score::Result<score::json::Any> {
            return MakeBufferSizeReport(score::json::Object{});
        });

    const auto needs = unit_.CreateConfigCalibrationProxy();

    ASSERT_FALSE(needs.has_value());
    EXPECT_EQ(needs.error(), CalibrationServerError::kInvalidInput);
}

TEST_F(FactoryTest, CreateRestControllerReturnsNonNullPointer)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::Factory::CreateRestController()");
    RecordProperty("Description", "Verifies that CreateRestController returns a RestController.");

    auto proxy = std::make_unique<ConfigCalibrationProxyMock>();
    auto provider = score::cpp::pmr::make_unique<config_provider::ConfigProviderMock>(score::cpp::pmr::get_default_resource());
    auto request_handler = unit_.CreateRequestHandler(std::move(proxy), std::move(provider), "");

    constexpr std::uint16_t kTestPort{8080U};
    EXPECT_NE(unit_.CreateRestController(std::move(request_handler), kTestPort), nullptr);
}

}  // namespace
}  // namespace score::config_management::calibration_server
