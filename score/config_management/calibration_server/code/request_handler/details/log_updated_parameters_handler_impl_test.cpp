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

#include "score/config_management/calibration_server/code/request_handler/details/log_updated_parameters_handler_impl.h"

#include "score/json/i_json_writer_mock.h"
#include "score/mw/log/logging.h"
#include "score/mw/log/recorder_mock.h"
#include "score/result/result.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <score/jthread.hpp>

namespace score
{
namespace config_management
{
namespace calibration_server
{
namespace test
{
namespace
{

using ::testing::_;
using ::testing::AnyNumber;
using ::testing::Invoke;
using ::testing::Matcher;
using ::testing::Return;

const score::mw::log::SlotHandle kHandle{42};
constexpr std::chrono::milliseconds kCyclicLoggingDelay = std::chrono::milliseconds(10000);

class LogUpdatedParametersHandlerTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        score::mw::log::SetLogRecorder(&recorder_mock_);
    }

    void TearDown() override {}

    void ConsumeUpdatedParameters(score::json::Object& updated_parameters,
                                  std::mutex& updated_parameters_mutex,
                                  std::shared_ptr<score::json::IJsonWriter> json_writer,
                                  std::mutex& expected_function_called_mutex,
                                  std::condition_variable& expected_function_called_cv,
                                  bool& expected_function_called,
                                  bool& new_updated_parameters)
    {
        LogUpdatedParametersHandler log_updated_parameters_handler(updated_parameters,
                                                                   new_updated_parameters,
                                                                   updated_parameters_mutex,
                                                                   kCyclicLoggingDelay,
                                                                   std::move(json_writer));

        score::cpp::jthread worker_thread{std::move(log_updated_parameters_handler)};

        // wait until worker_thread consumes updated_parameters
        {
            std::unique_lock expected_function_called_mutex_lock(expected_function_called_mutex);
            expected_function_called_cv.wait(expected_function_called_mutex_lock, [&]() {
                return expected_function_called;
            });
        }

        std::ignore = worker_thread.request_stop();
        worker_thread.join();
    }

    score::mw::log::RecorderMock recorder_mock_{};
};

TEST_F(LogUpdatedParametersHandlerTest, TestTheParametersGroupWithObjectFormatShallBeLogged)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Verifies that updated parameters will be logged successfully");
    RecordProperty("Verifies", "66147661, 66147676");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, score::mw::log::LogLevel::kInfo)).WillOnce(Return(kHandle));
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "Updated parameters:")).Times(1);
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "{\"param1\": 1, \"param2\": \"string value\"}")).Times(1);
    EXPECT_CALL(recorder_mock_, StopRecord(kHandle)).Times(1);

    auto json_writer_mock = std::make_shared<score::json::IJsonWriterMock>();
    std::mutex expected_function_called_mutex;
    std::condition_variable expected_function_called_cv;
    bool expected_function_called = false;
    EXPECT_CALL(*json_writer_mock, ToBuffer(Matcher<const score::json::Object&>(_))).WillOnce(Invoke([&]() {
        std::lock_guard<std::mutex> lock(expected_function_called_mutex);
        expected_function_called = true;
        expected_function_called_cv
            .notify_one();  // Notify that the call was made so that we know that the updated data is under processing
        return std::string{"{\"param1\": 1, \"param2\": \"string value\"}"};
    }));

    score::json::Object updated_parameters;
    std::mutex updated_parameters_mutex;
    {
        std::lock_guard<std::mutex> lock(updated_parameters_mutex);
        updated_parameters["param1"] = score::json::Any{std::uint32_t{1}};
        updated_parameters["param2"] = score::json::Any{std::string{"string value"}};
    }

    bool new_updated_parameters{true};
    ConsumeUpdatedParameters(updated_parameters,
                             updated_parameters_mutex,
                             json_writer_mock,
                             expected_function_called_mutex,
                             expected_function_called_cv,
                             expected_function_called,
                             new_updated_parameters);
}

TEST_F(LogUpdatedParametersHandlerTest, TestTheCachedParametersShallBeLoggedWhenNoUpdatedParametersReceived)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that updated parameters will be logged successfully from the cache when no updated "
                   "parameters received");
    RecordProperty("Verifies", "66147661, 66147676");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, score::mw::log::LogLevel::kInfo)).WillOnce(Return(kHandle));
    std::mutex expected_function_called_mutex;
    std::condition_variable expected_function_called_cv;
    bool expected_function_called = false;
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "Updated parameters:")).Times(1);
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "{}")).WillOnce(Invoke([&]() {
        std::lock_guard<std::mutex> lock(expected_function_called_mutex);
        expected_function_called = true;
        expected_function_called_cv
            .notify_one();  // Notify that the call was made so that we know that the updated data is under processing
    }));
    EXPECT_CALL(recorder_mock_, StopRecord(kHandle)).Times(1);

    auto json_writer_mock = std::make_shared<score::json::IJsonWriterMock>();
    EXPECT_CALL(*json_writer_mock, ToBuffer(Matcher<const score::json::Object&>(_))).Times(0);

    score::json::Object updated_parameters;
    std::mutex updated_parameters_mutex;
    {
        std::lock_guard<std::mutex> lock(updated_parameters_mutex);
        updated_parameters["param1"] = score::json::Any{std::uint32_t{1}};
        updated_parameters["param2"] = score::json::Any{std::string{"string value"}};
    }

    bool new_updated_parameters{false};
    ConsumeUpdatedParameters(updated_parameters,
                             updated_parameters_mutex,
                             json_writer_mock,
                             expected_function_called_mutex,
                             expected_function_called_cv,
                             expected_function_called,
                             new_updated_parameters);
}

TEST_F(LogUpdatedParametersHandlerTest, TestTheParametersGroupShallNotBeLoggedInCaseJsonWriterError)
{
    RecordProperty("Description", "Verifies that updated parameters shall not be logged when json_writer fails");
    RecordProperty("TestType", "Verification of the control flow and data flow");
    RecordProperty("DerivationTechnique", "Error guessing");
    RecordProperty("ASIL", "QM");

    // to log the json json_writer error
    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, score::mw::log::LogLevel::kError)).WillOnce(Return(kHandle));
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, _)).Times(AnyNumber());

    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, score::mw::log::LogLevel::kInfo)).WillOnce(Return(kHandle));
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "Updated parameters:")).Times(1);
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "{}")).Times(1);

    EXPECT_CALL(recorder_mock_, StopRecord(kHandle)).Times(2);

    auto json_writer_mock = std::make_shared<score::json::IJsonWriterMock>();
    std::mutex expected_function_called_mutex;
    std::condition_variable expected_function_called_cv;
    bool expected_function_called = false;
    EXPECT_CALL(*json_writer_mock, ToBuffer(Matcher<const score::json::Object&>(_))).WillOnce(Invoke([&]() {
        std::lock_guard<std::mutex> lock(expected_function_called_mutex);
        expected_function_called = true;
        expected_function_called_cv
            .notify_one();  // Notify that the call was made so that we know that the updated data is under processing
        return score::MakeUnexpected(score::json::Error::kUnknownError);
    }));

    score::json::Object updated_parameters;
    std::mutex updated_parameters_mutex;
    {
        std::lock_guard<std::mutex> lock(updated_parameters_mutex);
        updated_parameters["param1"] = score::json::Any{std::uint32_t{1}};
        updated_parameters["param2"] = score::json::Any{std::string{"string value!"}};
    }

    bool new_updated_parameters{true};
    ConsumeUpdatedParameters(updated_parameters,
                             updated_parameters_mutex,
                             json_writer_mock,
                             expected_function_called_mutex,
                             expected_function_called_cv,
                             expected_function_called,
                             new_updated_parameters);
}

}  // namespace
}  // namespace test
}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
