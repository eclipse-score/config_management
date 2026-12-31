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

#include "score/config_management/calibration_server/code/request_handler/details/request_handler_impl.h"

#include "score/config_management/calibration_server/code/error/error.h"
#include "score/config_management/calibration_server/code/proxies/config_calibration_proxy_mock.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"
#include "score/config_management/config_provider/code/config_provider/config_provider_mock.h"
#include "score/config_management/lib/parameter_set_json_serializer/error/error.h"
#include "score/config_management/lib/parameter_set_json_serializer/parameter_set_json_serializer_mock.h"

#include "score/filesystem/filestream/file_factory_mock.h"
#include "score/json/i_json_parser_mock.h"
#include "score/json/i_json_writer_mock.h"
#include "score/json/json_parser.h"
#include "score/json/json_writer.h"
#include "score/mw/log/logging.h"
#include "score/mw/log/recorder_mock.h"
#include "score/result/result.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <memory>
#include <thread>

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

using config_daemon::runtime_calibration::UpdateParameterSetError;
using config_provider::ConfigProviderError;
using ::testing::_;
using ::testing::ByMove;
using ::testing::Eq;
using ::testing::Invoke;
using ::testing::Matcher;
using ::testing::Return;
using ::testing::Truly;
using ::testing::Unused;

const score::mw::log::SlotHandle kHandle{42};
const std::string kParamSetName = "parameter_set_name_Par";
const std::string kParamSetNameWithoutSuffix = "parameter_set_name";
const std::string kParameterName = "parameter_name";
constexpr std::chrono::milliseconds kCyclicLoggingDelay = std::chrono::milliseconds(20);
const std::string kRequireParameterSetSuffix{"_Par"};
const std::string kEmptyParameterSetSuffix;
const std::string kSerializedPayload{R"({"parameter_name":1})"};

class RequestHandlerTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        config_calibration_mock_ = std::make_unique<ConfigCalibrationProxyMock>();
        config_provider_mock_ =
            score::cpp::pmr::make_unique<config_provider::ConfigProviderMock>(score::cpp::pmr::get_default_resource());
        file_factory_mock_ = std::make_unique<score::filesystem::FileFactoryMock>();
        auto json_serializer_mock = std::make_unique<config_management::ParameterSetJsonSerializerMock>();
        json_serializer_mock_ = json_serializer_mock.get();
        ON_CALL(*json_serializer_mock_, SerializeParameters(_)).WillByDefault(Invoke([](const score::json::Object&) {
            return score::Result<score::cpp::pmr::string>{score::cpp::pmr::string{kSerializedPayload}};
        }));
        json_serializer_ = std::move(json_serializer_mock);
        score::mw::log::SetLogRecorder(&recorder_mock_);
    }

    void TearDown() override
    {
        config_provider_mock_.reset();
        config_calibration_mock_.reset();
        request_handler_.reset();
    }

    score::json::Object GetTestParameterDeclaration(std::string param_name, std::string data_type)
    {
        score::json::Object param_declaration_object{};
        param_declaration_object["description"] = score::json::Any{std::string{"param declaration description"}};
        param_declaration_object["data_type"] = score::json::Any{std::string{data_type}};
        score::json::Object mc_support_object{};
        mc_support_object["characteristic"] = score::json::Any{std::string{"value"}};
        param_declaration_object["mc_support"] = std::move(mc_support_object);

        score::json::Object param_object{};
        param_object["parameter_name"] = score::json::Any{std::string{param_name}};
        param_object["parameter_declaration"] = score::json::Any{std::move(param_declaration_object)};

        return param_object;
    }

    void SetUpValidParameterSetsDeclaration(std::uint64_t updated_data,
                                            const score::json::IJsonParserMock* json_parser_mock_ptr)
    {
        auto declaration_file_json = GetParameterSetsDeclarationJson(kParamSetName, kParameterName);

        EXPECT_CALL(*json_parser_mock_ptr, FromFile)
            .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
        EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
            .WillOnce(::testing::Return(testing::ByMove(score::json::Any{updated_data})));
    }

    score::json::List GetParameterSetsDeclarationJson(std::string first_param_set_name,
                                                      std::string first_param_name = "parameter11")
    {
        score::json::List result{};

        // param set 1
        score::json::Object param_set1_object{};
        score::json::List param_set1_params{};

        score::json::Object param11_object{};
        param11_object["parameter_name"] = score::json::Any{std::string{first_param_name}};
        score::json::Object param11_declaration_object{};
        param11_declaration_object["description"] = score::json::Any{std::string{"param 1 declaration description"}};
        param11_declaration_object["data_type"] = score::json::Any{std::string{"uint64"}};
        param11_declaration_object["unit"] = score::json::Any{std::string{"hz"}};

        score::json::Object axis_mapping_element{};
        axis_mapping_element["ref_parameter_name"] = score::json::Any{std::string{"ref_parameter_name"}};
        axis_mapping_element["axis"] = score::json::Any{std::string{"axis"}};

        score::json::List axis_mapping_list{};
        axis_mapping_list.emplace_back(std::move(axis_mapping_element));
        score::json::Object mc_support_object11{};
        mc_support_object11["axis_mapping"] = std::move(axis_mapping_list);
        mc_support_object11["characteristic"] = score::json::Any{std::string{"value"}};
        score::json::Object limits_object11{};
        limits_object11["max"] = score::json::Any{std::uint64_t{10000}};
        limits_object11["min"] = score::json::Any{std::uint64_t{0}};
        mc_support_object11["limits"] = std::move(limits_object11);
        param11_declaration_object["mc_support"] = std::move(mc_support_object11);

        param11_object["parameter_declaration"] = score::json::Any{std::move(param11_declaration_object)};
        param_set1_params.emplace_back(std::move(param11_object));

        score::json::Object param12_object{};
        param12_object["parameter_name"] = score::json::Any{std::string{"parameter12"}};
        score::json::Object param12_declaration_object{};
        param12_declaration_object["description"] = score::json::Any{std::string{"param 2 declaration description"}};
        param12_declaration_object["data_type"] = score::json::Any{std::string{"int32"}};
        param12_declaration_object["unit"] = score::json::Any{std::string{"hz"}};

        score::json::Object mc_support_object12{};
        mc_support_object12["characteristic"] = score::json::Any{std::string{"value"}};
        score::json::Object limits_object12{};
        limits_object12["min"] = -1000;
        mc_support_object12["limits"] = std::move(limits_object12);
        param12_declaration_object["mc_support"] = std::move(mc_support_object12);

        param12_object["parameter_declaration"] = score::json::Any{std::move(param12_declaration_object)};
        param_set1_params.emplace_back(std::move(param12_object));
        param_set1_object["parameter_group_name"] = score::json::Any{std::string{first_param_set_name}};
        param_set1_object["parameter_group_declaration"] = score::json::Any{std::move(param_set1_params)};
        result.emplace_back(std::move(param_set1_object));

        return result;
    }

    std::unique_ptr<RequestHandler> request_handler_;
    std::unique_ptr<ConfigCalibrationProxyMock> config_calibration_mock_;
    score::cpp::pmr::unique_ptr<config_provider::ConfigProviderMock> config_provider_mock_;
    std::unique_ptr<score::filesystem::FileFactoryMock> file_factory_mock_;
    std::unique_ptr<config_management::ParameterSetJsonSerializer> json_serializer_;
    config_management::ParameterSetJsonSerializerMock* json_serializer_mock_{nullptr};
    score::mw::log::RecorderMock recorder_mock_{};
};

TEST_F(RequestHandlerTest, testConstructSuccessfully)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Constructing RequestHandler with ConfigCalibrationProxy and ConfigProvider.");

    EXPECT_NO_THROW(RequestHandler request_handler(std::move(config_calibration_mock_),
                                                   std::move(config_provider_mock_),
                                                   kRequireParameterSetSuffix,
                                                   std::move(json_serializer_)));
}

TEST_F(RequestHandlerTest, testConstructFailsWithNullFileFactory)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Constructing RequestHandler fails due to passing nullptr for FileFactory.");

    ASSERT_DEATH(RequestHandler request_handler(std::move(config_calibration_mock_),
                                                std::move(config_provider_mock_),
                                                kRequireParameterSetSuffix,
                                                std::move(json_serializer_),
                                                nullptr),
                 "");
}

TEST_F(RequestHandlerTest, testConstructFailsWithNullJsonSerializer)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::RequestHandler()");
    RecordProperty("Description", "Verifies that constructing RequestHandler terminates when no serializer is given.");

    ASSERT_DEATH(
        RequestHandler request_handler(
            std::move(config_calibration_mock_), std::move(config_provider_mock_), kRequireParameterSetSuffix, nullptr),
        "");
}

TEST_F(RequestHandlerTest, testConstructFailsWithNullConfigCalibrationProxy)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Constructing RequestHandler fails due to passing nullptr for ConfigCalibrationProxy.");

    ASSERT_DEATH(
        RequestHandler request_handler(
            nullptr, std::move(config_provider_mock_), kRequireParameterSetSuffix, std::move(json_serializer_)),
        "");
}
TEST_F(RequestHandlerTest, testConstructFailsWithNullConfigProvider)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Constructing RequestHandler fails due to passing nullptr for ConfigProvider.");

    ASSERT_DEATH(
        RequestHandler request_handler(
            std::move(config_calibration_mock_), nullptr, kRequireParameterSetSuffix, std::move(json_serializer_)),
        "");
}

TEST_F(RequestHandlerTest, TestHandlePutParameterFailDuetoParameterExpectedToBe1DArrayWith2Elements)
{
    std::string value{"[0]"};

    score::json::List declaration_file_json{};
    score::json::Object param_set_params_declaration{};
    score::json::List parameter_group_declaration{};
    score::json::Object parameter_declaration_object{};
    score::json::Object internal_parameter_declaration{};
    score::json::Object mc_support_object{};
    score::json::Object limits{};
    score::json::List dimensions{};
    dimensions.emplace_back(score::json::Any{size_t{2}});
    limits["max"] = score::json::Any{uint64_t{1000}};
    limits["min"] = score::json::Any{uint64_t{1}};
    mc_support_object["limits"] = std::move(limits);
    internal_parameter_declaration["dimensions"] = score::json::Any{std::move(dimensions)};
    internal_parameter_declaration["data_type"] = score::json::Any{std::string{"uint64"}};
    internal_parameter_declaration["mc_support"] = score::json::Any{std::move(mc_support_object)};
    parameter_declaration_object["parameter_name"] = score::json::Any{std::string{kParameterName}};
    parameter_declaration_object["parameter_declaration"] = score::json::Any{std::move(internal_parameter_declaration)};
    parameter_group_declaration.emplace_back(score::json::Any{std::move(parameter_declaration_object)});
    param_set_params_declaration["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
    param_set_params_declaration["parameter_group_declaration"] =
        score::json::Any{std::move(parameter_group_declaration)};
    declaration_file_json.emplace_back(std::move(param_set_params_declaration));

    // wrong data size, because it expected to be [x,x]
    score::json::List param_data_list;
    param_data_list.emplace_back(score::json::Any{uint64_t{1}});

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(param_data_list)})));

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});
    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDimensions);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValuePass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Verifies the control flow of HandlePutParameterValue() passing successfully. ");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "41406023");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    auto* json_writer_mock_ptr = new score::json::IJsonWriterMock();

    score::json::Object param_updated_data_expected;
    param_updated_data_expected[kParameterName] = score::json::Any{val_int};

    std::mutex expected_function_called_mutex;
    std::condition_variable expected_function_called_cv;
    bool expected_function_called = false;
    // to expect that the updated data is processed
    EXPECT_CALL(*json_writer_mock_ptr,
                ToBuffer(Matcher<const score::json::Object&>(
                    Truly([&param_updated_data_expected](const score::json::Object& arg) {
                        return (arg == param_updated_data_expected);
                    }))))
        .WillOnce(Return(std::string{"{\"parameter_name\": 1}"}));

    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, _)).Times(testing::AnyNumber()).WillRepeatedly(Return(kHandle));
    EXPECT_CALL(recorder_mock_, StopRecord(kHandle)).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "Updated parameters:")).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "{\"parameter_name\": 1}")).WillOnce(Invoke([&]() {
        std::lock_guard<std::mutex> lock(expected_function_called_mutex);
        expected_function_called = true;
        expected_function_called_cv
            .notify_one();  // Notify that the call was made so that we know that the updated data is under processing
    }));
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(kParamSetNameWithoutSuffix, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(kParamSetNameWithoutSuffix, _));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates());
    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_),
                                                        std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr},
                                                        std::shared_ptr<score::json::IJsonWriter>{json_writer_mock_ptr},
                                                        kCyclicLoggingDelay);
    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_TRUE(result.has_value());
    // wait until worker_thread consumes updated_parameters
    {
        std::unique_lock expected_function_called_mutex_lock(expected_function_called_mutex);
        expected_function_called_cv.wait(expected_function_called_mutex_lock, [&]() {
            return expected_function_called;
        });
    }
}

TEST_F(RequestHandlerTest, testHandlePutParameterValuePassWhenCallbackIsAlreadyRegistered)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies the control flow of HandlePutParameterValue() passing successfully when callback already "
                   "registered for parameter set. ");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    auto* json_writer_mock_ptr = new score::json::IJsonWriterMock();

    EXPECT_CALL(*json_writer_mock_ptr, ToBuffer(Matcher<const score::json::Object&>(_)))
        .WillOnce(Return(std::string{"{\"parameter_name\": 1}"}));
    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, _)).Times(testing::AnyNumber()).WillRepeatedly(Return(kHandle));
    EXPECT_CALL(recorder_mock_, StopRecord(kHandle)).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView).Times(testing::AnyNumber());

    std::mutex expected_function_called_mutex;
    std::condition_variable expected_function_called_cv;
    bool expected_function_called = false;
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "Updated parameters:")).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "{\"parameter_name\": 1}")).WillOnce(Invoke([&]() {
        std::lock_guard<std::mutex> lock(expected_function_called_mutex);
        expected_function_called = true;
        expected_function_called_cv
            .notify_one();  // Notify that the call was made so that we know that the updated data is under processing
    }));

    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);
    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(kParamSetNameWithoutSuffix, _))
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kCallbackAlreadySet)}));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates());

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_),
                                                        std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr},
                                                        std::shared_ptr<score::json::IJsonWriter>{json_writer_mock_ptr},
                                                        kCyclicLoggingDelay);

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_TRUE(result.has_value());

    // wait until worker_thread consumes updated_parameters
    {
        std::unique_lock expected_function_called_mutex_lock(expected_function_called_mutex);
        expected_function_called_cv.wait(expected_function_called_mutex_lock, [&]() {
            return expected_function_called;
        });
    }
}

TEST_F(RequestHandlerTest, testHandlePutParameterValuePassWhenCanNotCheckUpdateParameterSet)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "Verifies the control flow of HandlePutParameterValue() passing successfully when can't check update "
        "parameter set. ");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    auto* json_writer_mock_ptr = new score::json::IJsonWriterMock();
    EXPECT_CALL(*json_writer_mock_ptr, ToBuffer(Matcher<const score::json::Object&>(_)))
        .WillOnce(Return(std::string{"{\"parameter_name\": 1}"}));
    EXPECT_CALL(recorder_mock_, StartRecord(testing::_, _)).Times(testing::AnyNumber()).WillRepeatedly(Return(kHandle));
    EXPECT_CALL(recorder_mock_, StopRecord(kHandle)).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView).Times(testing::AnyNumber());

    std::mutex expected_function_called_mutex;
    std::condition_variable expected_function_called_cv;
    bool expected_function_called = false;
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "Updated parameters:")).Times(testing::AnyNumber());
    EXPECT_CALL(recorder_mock_, LogStringView(kHandle, "{\"parameter_name\": 1}")).WillOnce(Invoke([&]() {
        std::lock_guard<std::mutex> lock(expected_function_called_mutex);
        expected_function_called = true;
        expected_function_called_cv
            .notify_one();  // Notify that the call was made so that we know that the updated data is under processing
    }));

    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);
    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(kParamSetNameWithoutSuffix, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates())
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kProxyNotReady)}));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_),
                                                        std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr},
                                                        std::shared_ptr<score::json::IJsonWriter>{json_writer_mock_ptr},
                                                        kCyclicLoggingDelay);

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_TRUE(result.has_value());
    // wait until worker_thread consumes updated_parameters
    {
        std::unique_lock expected_function_called_mutex_lock(expected_function_called_mutex);
        expected_function_called_cv.wait(expected_function_called_mutex_lock, [&]() {
            return expected_function_called;
        });
    }
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDueToInvalidInput)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "Verifies the control flow of HandlePutParameterValue() when called with empty string parameter and value "
        "returns invalid input error.");

    std::string empty_parameter_name;
    std::string value;

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _)).Times(0);
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(empty_parameter_name, value)).Times(0);
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, empty_parameter_name, value);

    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoTimeout)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies the control flow of HandlePutParameterValue() when returning timeout error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(CalibrationServerError::kTimedOut)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kTimedOut);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoMiddlewareError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies the control flow of HandlePutParameterValue() when returning middleware error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(CalibrationServerError::kMiddlewareError)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kMiddlewareError);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoParsingError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies the control flow of HandlePutParameterValue() when returning parsing error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParsingError)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<UpdateParameterSetError>(*result.error()), UpdateParameterSetError::kParsingError);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoParameterSetNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "Verifies the control flow of HandlePutParameterValue() when returning parameter set not found error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParameterSetNotFound)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<UpdateParameterSetError>(*result.error()), UpdateParameterSetError::kParameterSetNotFound);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoParameterNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies the control flow of HandlePutParameterValue() when returning parameter not found error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParametersNotFound)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<UpdateParameterSetError>(*result.error()), UpdateParameterSetError::kParametersNotFound);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoSendLastUpdateNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "Verifies the control flow of HandlePutParameterValue() when returning last updated not found error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kSendLastUpdatedParameterSetFailed)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<UpdateParameterSetError>(*result.error()),
              UpdateParameterSetError::kSendLastUpdatedParameterSetFailed);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoParameterSetNotCalibratable)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "Verifies the control flow of HandlePutParameterValue() when returning not calibratable parameter set error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParameterSetNotCalibratable)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<UpdateParameterSetError>(*result.error()),
              UpdateParameterSetError::kParameterSetNotCalibratable);
}

TEST_F(RequestHandlerTest, testHandlePutParameterValueFailDuetoUnknownError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies the control flow of HandlePutParameterValue() when returning unknown set error.");

    uint64_t val_int{1};
    std::string value = std::to_string(val_int);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kUnknownError)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_EQ(static_cast<UpdateParameterSetError>(*result.error()), UpdateParameterSetError::kUnknownError);
}

TEST_F(RequestHandlerTest, testHandlePutParameterGroupsValuesPass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandlePutParameterGroupsValues() is calling "
                   "ConfigCalibrationProxy::UpdateParameterSet() successfully.");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "41406023");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    std::string parameter_set = R"(
    {
        "Distance": 20,
        "Speed": 50.1,
        "ErrorActive": true,
        "Message": "This is an example message"
    }
    )";
    const std::string serialized_payload{"serialized_payload"};

    auto distance_param = GetTestParameterDeclaration("Distance", "uint16");
    auto speed_param = GetTestParameterDeclaration("Speed", "double");
    auto error_active_param = GetTestParameterDeclaration("ErrorActive", "bool");
    auto message_param = GetTestParameterDeclaration("Message", "string");
    score::json::List param_set_params;
    param_set_params.emplace_back(std::move(distance_param));
    param_set_params.emplace_back(std::move(speed_param));
    param_set_params.emplace_back(std::move(error_active_param));
    param_set_params.emplace_back(std::move(message_param));

    score::json::Object param_set_object;
    param_set_object["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
    param_set_object["parameter_group_declaration"] = score::json::Any{std::move(param_set_params)};

    auto declaration_file_json = GetParameterSetsDeclarationJson("param_set_name_test_Par");
    declaration_file_json.emplace_back(std::move(param_set_object));

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    auto parameter_set_updated_result = score::json::JsonParser{}.FromBuffer(parameter_set);
    assert(parameter_set_updated_result.has_value());
    auto& param_updated_data = parameter_set_updated_result.value();

    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(std::move(param_updated_data))));

    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(Truly([](const score::json::Object& parameters) {
        return parameters.size() == 4U;
    }))).WillOnce(Return(ByMove(score::Result<score::cpp::pmr::string>{score::cpp::pmr::string{serialized_payload}})));
    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(kParamSetNameWithoutSuffix, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(kParamSetNameWithoutSuffix, serialized_payload));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates());
    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, parameter_set);

    EXPECT_TRUE(result.has_value());
}

TEST_F(RequestHandlerTest, testHandlePutParameterGroupsValuesPassWhenCanNotCheckUpdateParameterSet)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandlePutParameterGroupsValues() is calling "
                   "ConfigCalibrationProxy::UpdateParameterSet() successfully.");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "41406023");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    std::string parameter_set = R"(
    {
        "Distance": 20,
        "Speed": 50.1,
        "ErrorActive": true,
        "Message": "This is an example message"
    }
    )";
    const std::string serialized_payload{"serialized_payload"};

    auto distance_param = GetTestParameterDeclaration("Distance", "uint16");
    auto speed_param = GetTestParameterDeclaration("Speed", "double");
    auto error_active_param = GetTestParameterDeclaration("ErrorActive", "bool");
    auto message_param = GetTestParameterDeclaration("Message", "string");
    score::json::List param_set_params;
    param_set_params.emplace_back(std::move(distance_param));
    param_set_params.emplace_back(std::move(speed_param));
    param_set_params.emplace_back(std::move(error_active_param));
    param_set_params.emplace_back(std::move(message_param));

    score::json::Object param_set_object;
    param_set_object["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
    param_set_object["parameter_group_declaration"] = score::json::Any{std::move(param_set_params)};

    auto declaration_file_json = GetParameterSetsDeclarationJson("param_set_name_test_Par");
    declaration_file_json.emplace_back(std::move(param_set_object));

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    auto parameter_set_updated_result = score::json::JsonParser{}.FromBuffer(parameter_set);
    assert(parameter_set_updated_result.has_value());
    auto& param_updated_data = parameter_set_updated_result.value();

    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(std::move(param_updated_data))));

    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(Truly([](const score::json::Object& parameters) {
        return parameters.size() == 4U;
    }))).WillOnce(Return(ByMove(score::Result<score::cpp::pmr::string>{score::cpp::pmr::string{serialized_payload}})));
    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(kParamSetNameWithoutSuffix, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(kParamSetNameWithoutSuffix, serialized_payload));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates())
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kProxyNotReady)}));

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, parameter_set);

    EXPECT_TRUE(result.has_value());
}

TEST_F(RequestHandlerTest, TestHandleParameterGroupsFailDueToParameterExpectedToBe1DArrayWith2Elements)
{
    std::string value{"[0]"};

    score::json::List declaration_file_json{};
    score::json::Object param_set_params_declaration{};
    score::json::List parameter_group_declaration{};
    score::json::Object parameter_declaration_object{};
    score::json::Object internal_parameter_declaration{};
    score::json::Object mc_support_object{};
    score::json::Object limits{};
    score::json::List dimensions{};
    dimensions.emplace_back(score::json::Any{size_t{2}});
    limits["max"] = score::json::Any{uint64_t{1000}};
    limits["min"] = score::json::Any{uint64_t{1}};
    mc_support_object["limits"] = std::move(limits);
    internal_parameter_declaration["dimensions"] = score::json::Any{std::move(dimensions)};
    internal_parameter_declaration["data_type"] = score::json::Any{std::string{"uint64"}};
    internal_parameter_declaration["mc_support"] = score::json::Any{std::move(mc_support_object)};
    parameter_declaration_object["parameter_name"] = score::json::Any{std::string{kParameterName}};
    parameter_declaration_object["parameter_declaration"] = score::json::Any{std::move(internal_parameter_declaration)};
    parameter_group_declaration.emplace_back(score::json::Any{std::move(parameter_declaration_object)});
    param_set_params_declaration["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
    param_set_params_declaration["parameter_group_declaration"] =
        score::json::Any{std::move(parameter_group_declaration)};
    declaration_file_json.emplace_back(std::move(param_set_params_declaration));

    score::json::Object param_updated_data;
    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    // wrong data size, because it expected to be [x,x]
    score::json::List param_data_list;
    param_data_list.emplace_back(score::json::Any{uint64_t{1}});
    param_updated_data[kParameterName] = std::move(param_data_list);

    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(param_updated_data)})));

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});
    auto parameter_set = "{ \"" + kParameterName + "\" : " + value + "}";
    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, parameter_set);
    ;
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDimensions);
}

TEST_F(RequestHandlerTest, testHandlePutParameterGroupsValuesFailDueToTimeout)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandlePutParameterGroupsValues() is calling "
                   "ConfigCalibrationProxy::UpdateParameterSet() successfully with CheckParameterSetUpdates() returns "
                   "timeout error.");

    auto declaration_file_json = GetParameterSetsDeclarationJson(kParamSetName, kParameterName);
    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();

    std::string parameter_set = "{ \"parameter_name\" : 1}";
    auto param_set_json_result = score::json::JsonParser{}.FromBuffer(parameter_set);
    ASSERT_TRUE(param_set_json_result);

    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(std::move(param_set_json_result.value()))));

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(kParamSetNameWithoutSuffix, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(kParamSetNameWithoutSuffix, kSerializedPayload))
        .WillOnce(Return(score::Unexpected{MakeError(CalibrationServerError::kTimedOut)}));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates()).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, parameter_set);
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kTimedOut);
}

TEST_F(RequestHandlerTest, testHandleGetParameterGroupValuesPass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that HandleGetParameterGroupValues() is calling ConfigProvider::GetParameterSet() successfully.");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "41406023");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    static const score::json::JsonParser kJsonParser{};

    std::string parameter_set = R"({
    "parameters": {
        "alg_abort_ccm_offset_distance": 100,
        "alg_abort_ccm_offset_duration": 3.2223,
        "alg_abort_distance_debounce_after_cut_off": 150,
        "alg_abort_distance_debounce_before_cut_off": 50,
        "alg_abort_distance_lane_depending_on_speed_base_value_x": [[
            16.6700001,
            27.7700005,
            37,
            50
        ], [29, 39, 29]
        ],
        "alg_abort_distance_location" : "Egypt",
        "alg_abort_distance_locations_places" : [["Cairo", "munich"], ["NewYork", "mexico"]]
    }
    })";
    std::string expected_result = R"(
    {
        "alg_abort_ccm_offset_distance": 100,
        "alg_abort_ccm_offset_duration": 3.2223,
        "alg_abort_distance_debounce_after_cut_off": 150,
        "alg_abort_distance_debounce_before_cut_off": 50,
        "alg_abort_distance_lane_depending_on_speed_base_value_x": [[16.6700001, 27.7700005, 37, 50], [29, 39, 29]],
        "alg_abort_distance_location": "Egypt",
        "alg_abort_distance_locations_places": [["Cairo", "munich"], ["NewYork", "mexico"]]
    })";

    auto expected_parameter_set =
        std::make_shared<config_provider::ParameterSet>(std::move(kJsonParser.FromBuffer(parameter_set).value()));

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));
    auto result = request_handler_->HandleGetParameterGroupValues(kParamSetName).value();

    auto expected_json = kJsonParser.FromBuffer(expected_result).value();
    auto result_json = kJsonParser.FromBuffer(result).value();
    EXPECT_EQ(result_json, expected_json);
}

TEST_F(RequestHandlerTest, testHandleGetParameterGroupValuesFailsDueToObjectCastingError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterGroupValues() fails when ConfigProvider::GetParameterSet() returns "
                   "object casting error.");
    static const score::json::JsonParser kJsonParser{};

    std::string parameter_set = R"(
    [
    {
    "parameters": {
        "alg_abort_ccm_offset_distance": 100,
        "alg_abort_ccm_offset_duration": 3,
        "alg_abort_distance_debounce_after_cut_off": 150,
        "alg_abort_distance_debounce_before_cut_off": 50,
        "alg_abort_distance_lane_depending_on_speed_base_value_x": [[
            16.6700001,
            27.7700005,
            37,
            50
        ], [29, 39, 29]
        ],
        "alg_abort_distance_location": "Egypt",
        "alg_abort_distance_locations_places": [["Cairo", "munich"], ["NewYork", "mexico"]]
        }
    }
    ]
    )";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>{parameter_set_object};

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    EXPECT_FALSE(request_handler_->HandleGetParameterGroupValues(kParamSetName).has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValuePass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that HandleGetParameterValue() is calling ConfigProvider::GetParameterSet() successfully.");
    RecordProperty("TestType", "Requirements-based test");
    RecordProperty("Verifies", "41406023");
    RecordProperty("DerivationTechnique", "Analysis of requirements");

    static const score::json::JsonParser kJsonParser{};

    std::string expected_value = "1";
    std::string parameter_set = R"(
    {
        "parameters": {
                "parameter_name": 1
        }
    })";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>{parameter_set_object};

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    EXPECT_EQ(request_handler_->HandleGetParameterValue(kParamSetName, kParameterName).value(), expected_value);
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailesDueToIncorrectSuffix)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that HandleGetParameterValue() is calling ConfigProvider::GetParameterSet() successfully.");
    RecordProperty("TestType", "Verification of the control flow and data flow");
    RecordProperty("Verifies", "score::config_management::calibration_server::RequestHandler::HandleGetParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string parameter_set_name = {"P"};
    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(parameter_set_name, "foo");
    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueToProxyNotReady)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterValue() is failing when ConfigProvider::GetParameterSet() returns "
                   "proxy not ready error.");
    static const score::json::JsonParser kJsonParser{};

    std::string emptry_param_set_name;

    std::string parameter_set = R"(
    {
        "parameters": {
                "parameter_name":
                {
                    "value" : 1
                }
        }
    })";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>{parameter_set_object};

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(score::MakeUnexpected(config_management::config_provider::ConfigProviderError::kProxyNotReady)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(kParamSetName, kParameterName);

    EXPECT_FALSE(result.has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueObjectCastingError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterValue() is failing when ConfigProvider::GetParameterSet() returns "
                   "object casting error.");
    static const score::json::JsonParser kJsonParser{};

    std::string parameter_set = R"("NotAnObject")";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>{parameter_set_object};

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(kParamSetName, kParameterName);

    EXPECT_FALSE(result.has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueToParsingFailure)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterValue() is failing when ConfigProvider::GetParameterSet() returns "
                   "parsing failure error.");
    static const score::json::JsonParser kJsonParser{};

    std::string parameter_set = R"(
    {
        "not_parameters": {
            "parameter_name": "1"
        }
    })";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>{parameter_set_object};

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(kParamSetName, kParameterName);

    EXPECT_FALSE(result.has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueToParameterObjectCastingError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterValue() is failing when ConfigProvider::GetParameterSet() returns "
                   "object castin error.");
    static const score::json::JsonParser kJsonParser{};

    std::string parameter_set = R"({
    "parameters": "NotAnObject"
    })";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>(parameter_set_object);

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(kParamSetName, kParameterName);

    EXPECT_FALSE(result.has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueToParameterNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterValue() is failing when ConfigProvider::GetParameterSet() returns "
                   " parameter not found error.");
    static const score::json::JsonParser kJsonParser{};

    std::string parameter_set = R"(
    {
        "parameters": {
                "different_parameter_name": {}
        }
    })";

    auto parameter_set_object =
        std::make_shared<const config_provider::ParameterSet>(kJsonParser.FromBuffer(parameter_set).value());
    auto expected_parameter_set =
        score::Result<std::shared_ptr<const config_provider::ParameterSet>>(parameter_set_object);

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(expected_parameter_set));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(kParamSetName, kParameterName);

    EXPECT_FALSE(result.has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueToInvalidValue)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that HandleGetParameterValue() is failing when ConfigProvider::GetParameterSet() returns "
                   "not found value error.");
    static const score::json::JsonParser kJsonParser{};

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(score::MakeUnexpected(config_management::config_provider::ConfigProviderError::kValueNotFound)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    EXPECT_FALSE(request_handler_->HandleGetParameterGroupValues(kParamSetName).has_value());
}

TEST_F(RequestHandlerTest, testHandleGetParameterValueFailsDueToMissingParameterSetSuffix)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "Verifies that HandleGetParameterValue() is failing when a set name without suffix '_Par' is provided.");

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterGroupValues(kParamSetNameWithoutSuffix);
    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);

    result = request_handler_->HandleGetParameterGroupValues("ABC");
    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, testHandleGetDeclarationsSucceeds)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Verifies that HandleGetDeclarations() succeeds to get calibration declarations");

    const auto* parameters_sets_data = R"({
    "parameter_group_name": "parameter_set1",
    "parameter_group_declaration": [
        {
            "parameter_declaration": {
                "data_type": "int32",
                "description": "description",
                "unit": "hz"
            },
            "parameter_name": "parameter1"
        }
    ]
})";

    auto good_file = [&](Unused, Unused) -> std::unique_ptr<std::iostream> {
        auto good_ss_uptr = std::make_unique<std::stringstream>();
        *good_ss_uptr << parameters_sets_data;
        return good_ss_uptr;
    };

    EXPECT_CALL(*file_factory_mock_, Open(Eq(score::filesystem::Path("./etc/parameter_declaration.json")), _))
        .WillOnce(Invoke(good_file));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_));

    auto get_declarations_result = request_handler_->HandleGetDeclarations();
    ASSERT_TRUE(get_declarations_result.has_value());
    ASSERT_EQ(get_declarations_result.value(), parameters_sets_data);
}

TEST_F(RequestHandlerTest, testHandleGetDeclarationsFailsDueToBadFile)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that HandleGetDeclarations() fails to get calibration declarations when FileFactory fails "
                   "to open JSON file");

    auto bad_file = [](Unused, Unused) -> std::unique_ptr<std::iostream> {
        auto bad_ss_uptr = std::make_unique<std::stringstream>();
        bad_ss_uptr->setstate(std::ios_base::badbit);
        return bad_ss_uptr;
    };

    EXPECT_CALL(*file_factory_mock_, Open(Eq(score::filesystem::Path("./etc/parameter_declaration.json")), _))
        .WillOnce(Invoke(bad_file));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_));

    auto get_declarations_result = request_handler_->HandleGetDeclarations();
    ASSERT_FALSE(get_declarations_result.has_value());
    ASSERT_EQ(get_declarations_result.error(), MakeError(CalibrationServerError::kDeclarationFileMalformed));
}

TEST_F(RequestHandlerTest, testHandleGetDeclarationsFailsDueTokCouldNotOpenFileStreamError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that HandleGetDeclarations() fails to get calibration declarations when FileFactory "
                   "returns kCouldNotOpenFileStream error");

    EXPECT_CALL(*file_factory_mock_, Open(Eq(score::filesystem::Path("./etc/parameter_declaration.json")), _))
        .WillOnce(Return(ByMove(score::MakeUnexpected(score::filesystem::ErrorCode::kCouldNotOpenFileStream))));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_));

    auto get_declarations_result = request_handler_->HandleGetDeclarations();
    ASSERT_FALSE(get_declarations_result.has_value());
    ASSERT_EQ(get_declarations_result.error(), MakeError(CalibrationServerError::kDeclarationFileMalformed));
}

TEST_F(RequestHandlerTest, testHandleGetDeclarationsFailsDueToNullptrReturn)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that HandleGetDeclarations() fails to get calibration declarations when FileFactory "
                   "returns nullptr result");

    EXPECT_CALL(*file_factory_mock_, Open(Eq(score::filesystem::Path("./etc/parameter_declaration.json")), _))
        .WillOnce(Return(ByMove(nullptr)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_));

    auto get_declarations_result = request_handler_->HandleGetDeclarations();
    ASSERT_FALSE(get_declarations_result.has_value());
    ASSERT_EQ(get_declarations_result.error(), MakeError(CalibrationServerError::kDeclarationFileMalformed));
}

TEST_F(RequestHandlerTest, HandlePutParameterGroupsValuesFailsDueToDeclarationFileDataNotJsonList)
{
    std::string parameter_set_data{"data"};
    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    score::json::Object declaration_file_json{};
    score::json::List params{};
    params.emplace_back(score::json::Any{std::string{kParamSetName}});
    declaration_file_json[kParameterName] = std::move(params);

    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{score::json::Object{}})));
    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, parameter_set_data);
    ASSERT_FALSE(result.has_value());
    ASSERT_EQ(result.error(), MakeError(CalibrationServerError::kParameterDeclarationInvalidFormat));
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsDueToDeclarationFileDataNotJsonList)
{
    std::string parameter_data{"data"};
    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    score::json::Object declaration_file_json{};
    score::json::List params{};
    params.emplace_back(score::json::Any{std::string{kParamSetName}});
    declaration_file_json[kParameterName] = std::move(params);

    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::uint64_t{1}})));
    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, parameter_data);
    ASSERT_FALSE(result.has_value());
    ASSERT_EQ(result.error(), MakeError(CalibrationServerError::kParameterDeclarationInvalidFormat));
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsDueToEmptyParameterName)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Verifies HandlePutParameterValue fails when empty parameter_name is provided");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string empty_parameter_name;
    std::string value{"123"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, empty_parameter_name, value);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsDueToEmptyValue)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "Verifies HandlePutParameterValue fails when empty value is provided");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string value;

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, value);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsDueToInvalidParameterSetNameSize)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandlePutParameterValue fails when parameter set name is shorter than suffix");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string short_param_set_name{"ABC"};
    std::string value{"123"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterValue(short_param_set_name, kParameterName, value);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsDueToInvalidParameterSetNameSuffix)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandlePutParameterValue fails when parameter set name doesn't end with _Par");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string invalid_param_set_name{"parameter_set_name_Wrong"};
    std::string value{"123"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterValue(invalid_param_set_name, kParameterName, value);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandlePutParameterGroupsValuesFailsDueToInvalidParameterSetNameSize)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandlePutParameterGroupsValues fails when parameter set name is shorter than suffix");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterGroupsValues()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string short_param_set_name{"ABC"};
    std::string value{"{\"param\": 123}"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterGroupsValues(short_param_set_name, value);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandlePutParameterGroupsValuesFailsDueToInvalidParameterSetNameSuffix)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandlePutParameterGroupsValues fails when parameter set name doesn't end with _Par");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterGroupsValues()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string invalid_param_set_name{"parameter_set_name_Wrong"};
    std::string value{"{\"param\": 123}"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandlePutParameterGroupsValues(invalid_param_set_name, value);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterGroupValuesFailsDueToInvalidParameterSetNameSize)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandleGetParameterGroupValues fails when parameter set name is shorter than suffix");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterGroupValues()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string short_param_set_name{"ABC"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterGroupValues(short_param_set_name);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterGroupValuesFailsDueToInvalidParameterSetNameSuffix)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandleGetParameterGroupValues fails when parameter set name doesn't end with _Par");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterGroupValues()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string invalid_param_set_name{"parameter_set_name_Wrong"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterGroupValues(invalid_param_set_name);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterValueFailsDueToInvalidParameterSetNameSize)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandleGetParameterValue fails when parameter set name is shorter than suffix");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string short_param_set_name{"ABC"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(short_param_set_name, kParameterName);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterValueFailsDueToInvalidParameterSetNameSuffix)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies HandleGetParameterValue fails when parameter set name doesn't end with _Par");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    std::string invalid_param_set_name{"parameter_set_name_Wrong"};

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_));

    auto result = request_handler_->HandleGetParameterValue(invalid_param_set_name, kParameterName);

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterGroupValuesAcceptsNameWithoutSuffixWhenSuffixNotRequired)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that HandleGetParameterGroupValues() accepts a parameter set name without the '_Par' "
                   "suffix and forwards it unchanged when the suffix is not required.");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterGroupValues()");
    RecordProperty("DerivationTechnique", "Error guessing");

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(score::MakeUnexpected(config_management::config_provider::ConfigProviderError::kValueNotFound)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kEmptyParameterSetSuffix,
                                                        std::move(json_serializer_));

    const auto result = request_handler_->HandleGetParameterGroupValues(kParamSetNameWithoutSuffix);

    EXPECT_FALSE(result.has_value());
    EXPECT_NE(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterGroupValuesDoesNotStripSuffixWhenSuffixNotRequired)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that HandleGetParameterGroupValues() forwards a '_Par' suffixed name unchanged, without "
                   "stripping it, when the suffix is not required.");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterGroupValues()");
    RecordProperty("DerivationTechnique", "Error guessing");

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetName}, _))
        .WillOnce(Return(score::MakeUnexpected(config_management::config_provider::ConfigProviderError::kValueNotFound)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kEmptyParameterSetSuffix,
                                                        std::move(json_serializer_));

    EXPECT_FALSE(request_handler_->HandleGetParameterGroupValues(kParamSetName).has_value());
}

TEST_F(RequestHandlerTest, HandleGetParameterValueAcceptsNameWithoutSuffixWhenSuffixNotRequired)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that HandleGetParameterValue() accepts a parameter set name without the '_Par' suffix "
                   "and forwards it unchanged when the suffix is not required.");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterValue()");
    RecordProperty("DerivationTechnique", "Error guessing");

    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{kParamSetNameWithoutSuffix}, _))
        .WillOnce(Return(score::MakeUnexpected(config_management::config_provider::ConfigProviderError::kValueNotFound)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kEmptyParameterSetSuffix,
                                                        std::move(json_serializer_));

    const auto result = request_handler_->HandleGetParameterValue(kParamSetNameWithoutSuffix, kParameterName);

    EXPECT_FALSE(result.has_value());
    EXPECT_NE(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandleGetParameterGroupValuesAcceptsShortNameWhenSuffixNotRequired)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "Verifies that a name shorter than the '_Par' suffix is not rejected as invalid input when the "
                   "suffix is not required.");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandleGetParameterGroupValues()");
    RecordProperty("DerivationTechnique", "Boundary value analysis");

    const std::string short_name{"AB"};
    EXPECT_CALL(*config_provider_mock_, GetParameterSet(std::string_view{short_name}, _))
        .WillOnce(Return(score::MakeUnexpected(config_management::config_provider::ConfigProviderError::kValueNotFound)));

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kEmptyParameterSetSuffix,
                                                        std::move(json_serializer_));

    const auto result = request_handler_->HandleGetParameterGroupValues(short_name);

    EXPECT_FALSE(result.has_value());
    EXPECT_NE(static_cast<CalibrationServerError>(*result.error()), CalibrationServerError::kInvalidInput);
}

TEST_F(RequestHandlerTest, HandlePutParameterValueSendsSerializedParameter)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Generation and analysis of equivalence classes");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("Description",
                   "Verifies that HandlePutParameterValue() serializes the parsed parameter and sends the serializer "
                   "output as parameter set.");

    uint64_t val_int{1};
    const std::string serialized_payload{"serialized_payload"};
    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);

    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(Truly([&val_int](const score::json::Object& parameters) {
        const auto parameter = parameters.find(kParameterName);
        return (parameters.size() == 1U) && (parameter != parameters.end()) &&
               (parameter->second.As<std::uint64_t>().value_or(0U) == val_int);
    }))).WillOnce(Return(ByMove(score::Result<score::cpp::pmr::string>{score::cpp::pmr::string{serialized_payload}})));
    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _));
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(kParamSetNameWithoutSuffix, serialized_payload));
    EXPECT_CALL(*config_provider_mock_, CheckParameterSetUpdates());

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, std::to_string(val_int));

    EXPECT_TRUE(result.has_value());
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsWhenSerializationFails)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("Description",
                   "Verifies that HandlePutParameterValue() returns the serializer error and sends nothing when the "
                   "parameter cannot be serialized as per the contract.");

    uint64_t val_int{1};
    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    SetUpValidParameterSetsDeclaration(val_int, json_parser_mock_ptr);
    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(_))
        .WillOnce(Return(ByMove(score::Result<score::cpp::pmr::string>{score::Unexpected{config_management::MakeError(
            config_management::ParameterSetJsonSerializerError::kUnsupportedValueType)}})));

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _)).Times(0);
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _)).Times(0);

    request_handler_ = std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                                        std::move(config_provider_mock_),
                                                        kRequireParameterSetSuffix,
                                                        std::move(json_serializer_),
                                                        std::move(file_factory_mock_),
                                                        std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr},
                                                        std::make_shared<score::json::JsonWriter>(),
                                                        kCyclicLoggingDelay);

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, std::to_string(val_int));

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), config_management::ParameterSetJsonSerializerError::kUnsupportedValueType);
}

TEST_F(RequestHandlerTest, HandlePutParameterGroupsValuesFailsWhenSerializationFails)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterGroupsValues()");
    RecordProperty("Description",
                   "Verifies that HandlePutParameterGroupsValues() returns the serializer error and sends nothing when "
                   "the parameters cannot be serialized as per the contract.");

    const std::string parameter_set{R"({"parameter_name": 1})"};
    auto declaration_file_json = GetParameterSetsDeclarationJson(kParamSetName, kParameterName);

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    auto parameter_set_json = score::json::JsonParser{}.FromBuffer(parameter_set);
    ASSERT_TRUE(parameter_set_json.has_value());
    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(::testing::Return(testing::ByMove(score::json::Any{std::move(declaration_file_json)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(::testing::Return(testing::ByMove(std::move(parameter_set_json.value()))));
    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(_))
        .WillOnce(Return(ByMove(score::Result<score::cpp::pmr::string>{score::Unexpected{config_management::MakeError(
            config_management::ParameterSetJsonSerializerError::kUnsupportedValueType)}})));

    EXPECT_CALL(*config_provider_mock_, OnChangedParameterSet(_, _)).Times(0);
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _)).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, parameter_set);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), config_management::ParameterSetJsonSerializerError::kUnsupportedValueType);
}

TEST_F(RequestHandlerTest, HandlePutParameterGroupsValuesFailsWhenInputIsNotJson)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterGroupsValues()");
    RecordProperty("Description",
                   "Verifies that HandlePutParameterGroupsValues() returns the parsing error and neither validates, "
                   "serializes nor sends anything when the input is not JSON.");

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(Return(ByMove(score::json::Any{GetParameterSetsDeclarationJson(kParamSetName, kParameterName)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(Return(ByMove(score::Result<score::json::Any>{
            score::Unexpected{score::json::MakeError(score::json::Error::kParsingError)}})));
    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(_)).Times(0);
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _)).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, R"({"Speed":)");

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::json::Error::kParsingError);
}

TEST_F(RequestHandlerTest, HandlePutParameterGroupsValuesFailsWhenInputIsNotJsonObject)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterGroupsValues()");
    RecordProperty("Description",
                   "Verifies that HandlePutParameterGroupsValues() returns kWrongType and sends nothing when the "
                   "input is valid JSON but not a JSON object.");

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(Return(ByMove(score::json::Any{GetParameterSetsDeclarationJson(kParamSetName, kParameterName)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer).WillOnce(Return(ByMove(score::json::Any{std::string{"str"}})));
    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(_)).Times(0);
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _)).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterGroupsValues(kParamSetName, R"("str")");

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::json::Error::kWrongType);
}

TEST_F(RequestHandlerTest, HandlePutParameterValueFailsWhenValueIsNotJson)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::RequestHandler::HandlePutParameterValue()");
    RecordProperty("Description",
                   "Verifies that HandlePutParameterValue() returns the parsing error and neither serializes nor "
                   "sends anything when the value is not JSON.");

    auto* json_parser_mock_ptr = new score::json::IJsonParserMock();
    EXPECT_CALL(*json_parser_mock_ptr, FromFile)
        .WillOnce(Return(ByMove(score::json::Any{GetParameterSetsDeclarationJson(kParamSetName, kParameterName)})));
    EXPECT_CALL(*json_parser_mock_ptr, FromBuffer)
        .WillOnce(Return(ByMove(score::Result<score::json::Any>{
            score::Unexpected{score::json::MakeError(score::json::Error::kParsingError)}})));
    EXPECT_CALL(*json_serializer_mock_, SerializeParameters(_)).Times(0);
    EXPECT_CALL(*config_calibration_mock_, UpdateParameterSet(_, _)).Times(0);

    request_handler_ =
        std::make_unique<RequestHandler>(std::move(config_calibration_mock_),
                                         std::move(config_provider_mock_),
                                         kRequireParameterSetSuffix,
                                         std::move(json_serializer_),
                                         std::move(file_factory_mock_),
                                         std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr});

    auto result = request_handler_->HandlePutParameterValue(kParamSetName, kParameterName, R"({"Speed":)");

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::json::Error::kParsingError);
}
}  // namespace
}  // namespace test
}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
