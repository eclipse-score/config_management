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

#include "score/config_management/calibration_server/code/proxies/details/config_calibration/config_calibration_proxy_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include <gtest/gtest.h>

#include <memory>
#include <string>

namespace score::config_management::calibration_server
{
namespace
{

using Result = config_management::mw_com_types::UpdateParameterSetResult;
using Error = config_daemon::runtime_calibration::UpdateParameterSetError;

class ConfigCalibrationProxyTest : public ::testing::Test
{
  protected:
    ConfigCalibrationProxyTest()
        : proxy_{std::make_unique<ConfigCalibrationProxy>()},
          fake_{proxy_.get()},
          implementation_{std::move(proxy_), sizing_}
    {
    }

    const score::config_management::config_provider::AdditionalShmSizing sizing_{32U, 8U};
    std::unique_ptr<ConfigCalibrationProxy> proxy_;
    ConfigCalibrationProxy* fake_;
    ConfigCalibrationProxyImpl implementation_;
};

TEST_F(ConfigCalibrationProxyTest, CopiesAndReusesBothBuffers)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of requirements");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::ConfigCalibrationProxyImpl::UpdateParameterSet()");
    RecordProperty("Description", "Verifies that name and payload are copied into reusable method argument buffers.");

    ASSERT_TRUE(implementation_.UpdateParameterSet("name", "{\"a\":1}").has_value());
    EXPECT_EQ(fake_->update_parameter_set.name, "name");
    EXPECT_EQ(fake_->update_parameter_set.payload, "{\"a\":1}");
    EXPECT_EQ(fake_->update_parameter_set.name_buffer->Capacity(), sizing_.max_name_length);
    EXPECT_EQ(fake_->update_parameter_set.payload_buffer->Capacity(), sizing_.max_payload_size);
    ASSERT_TRUE(implementation_.UpdateParameterSet("n", "{}").has_value());
    EXPECT_EQ(fake_->update_parameter_set.name, "n");
    EXPECT_EQ(fake_->update_parameter_set.payload, "{}");
    EXPECT_EQ(fake_->update_parameter_set.calls, 2U);
}

TEST_F(ConfigCalibrationProxyTest, RejectsOversizedInputsAndCapacityChanges)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of boundary values");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::ConfigCalibrationProxyImpl::UpdateParameterSet()");
    RecordProperty("Description", "Verifies that names or payloads exceeding the buffer sizes are rejected.");

    EXPECT_FALSE(implementation_.UpdateParameterSet("123456789", "{}").has_value());
    EXPECT_FALSE(implementation_.UpdateParameterSet("name", std::string(33U, 'x')).has_value());
    ASSERT_TRUE(implementation_.UpdateParameterSet("name", "{}").has_value());
    EXPECT_EQ(fake_->update_parameter_set.calls, 1U);
}

TEST_F(ConfigCalibrationProxyTest, AcceptsValuesExactlyAtCapacity)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of boundary values");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::ConfigCalibrationProxyImpl::UpdateParameterSet()");
    RecordProperty("Description", "Verifies that name and payload exactly at buffer capacity are accepted.");

    const std::string name(sizing_.max_name_length, 'n');
    const std::string payload(sizing_.max_payload_size, 'p');
    ASSERT_TRUE(implementation_.UpdateParameterSet(name, payload).has_value());
    EXPECT_EQ(fake_->update_parameter_set.name, name);
    EXPECT_EQ(fake_->update_parameter_set.payload, payload);
}

TEST_F(ConfigCalibrationProxyTest, ConstructionWithZeroSizingFails)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of boundary values");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies",
                   "::score::config_management::calibration_server::ConfigCalibrationProxyImpl::ConfigCalibrationProxyImpl()");
    RecordProperty("Description", "Verifies that construction with a zero buffer size terminates.");

    EXPECT_DEATH((ConfigCalibrationProxyImpl{std::make_unique<ConfigCalibrationProxy>(), {0U, 8U}}), "");
    EXPECT_DEATH((ConfigCalibrationProxyImpl{std::make_unique<ConfigCalibrationProxy>(), {32U, 0U}}), "");
}

TEST_F(ConfigCalibrationProxyTest, HandlesMiddlewareFailures)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::ConfigCalibrationProxyImpl::UpdateParameterSet()");
    RecordProperty("Description", "Verifies that allocation and method call failures map to kMiddlewareError.");

    fake_->update_parameter_set.fail_allocate = true;
    auto result = implementation_.UpdateParameterSet("name", "{}");
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), CalibrationServerError::kMiddlewareError);
    fake_->update_parameter_set.fail_allocate = false;
    fake_->update_parameter_set.fail_call = true;
    result = implementation_.UpdateParameterSet("name", "{}");
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), CalibrationServerError::kMiddlewareError);
}

TEST_F(ConfigCalibrationProxyTest, MapsServiceErrors)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Analysis of equivalence classes and boundary values");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::ConfigCalibrationProxyImpl::UpdateParameterSet()");
    RecordProperty("Description", "Verifies that every service result is mapped to the matching error.");

    const std::pair<Result, Error> cases[] = {
        {Result::kParsingError, Error::kParsingError},
        {Result::kParameterSetNotFound, Error::kParameterSetNotFound},
        {Result::kParametersNotFound, Error::kParametersNotFound},
        {Result::kSendLastUpdatedParameterSetFailed, Error::kSendLastUpdatedParameterSetFailed},
        {Result::kParameterSetNotCalibratable, Error::kParameterSetNotCalibratable},
        {Result::kUnknownError, Error::kUnknownError},
        {static_cast<Result>(255U), Error::kUnknownError},
    };
    for (const auto& entry : cases)
    {
        fake_->update_parameter_set.response = entry.first;
        auto result = implementation_.UpdateParameterSet("name", "{}");
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), entry.second);
    }
}

}  // namespace
}  // namespace score::config_management::calibration_server
