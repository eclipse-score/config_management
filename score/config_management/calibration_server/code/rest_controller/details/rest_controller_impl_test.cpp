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

#include "score/config_management/calibration_server/code/rest_controller/details/rest_controller_impl.h"

#include "score/config_management/calibration_server/code/error/error.h"
#include "score/config_management/calibration_server/code/request_handler/request_handler_mock.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include <crow.h>

#include "score/config_management/config_provider/code/config_provider/error/error.h"
#include "score/json/error.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <chrono>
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
using score::config_management::config_provider::ConfigProviderError;
using ::testing::_;
using ::testing::Return;

class RequestHandlerMockFactory
{
  public:
    std::unique_ptr<RequestHandlerMock> Create()
    {
        auto tmp_ptr = std::make_unique<RequestHandlerMock>();
        mock_request_handler_raw_ptr_ = tmp_ptr.get();
        return tmp_ptr;
    }

    RequestHandlerMock* GetRawPointer()
    {
        return mock_request_handler_raw_ptr_;
    }

  private:
    RequestHandlerMock* mock_request_handler_raw_ptr_;
};

class RestControllerTest : public ::testing::Test
{
  protected:
    RestControllerTest()
    {
        crow_app_ = std::make_unique<crow::SimpleApp>();
        crow_app_raw_ptr_ = crow_app_.get();
        RequestHandlerMockFactory request_handler_mock_factory;
        mock_request_handler_ = request_handler_mock_factory.Create();
        mock_request_handler_raw_ptr_ = request_handler_mock_factory.GetRawPointer();
        rest_controller_ =
            std::make_unique<RestController>(std::move(mock_request_handler_), 8085, std::move(crow_app_));
        rest_controller_->Initialize();
        crow_app_raw_ptr_->validate();
    }

    ~RestControllerTest()
    {
        rest_controller_.reset();
        mock_request_handler_.reset();
    }

    std::unique_ptr<crow::SimpleApp> crow_app_;
    crow::SimpleApp* crow_app_raw_ptr_;
    std::unique_ptr<RestController> rest_controller_;
    std::unique_ptr<RequestHandlerMock> mock_request_handler_;
    RequestHandlerMock* mock_request_handler_raw_ptr_;
};

TEST_F(RestControllerTest, RestControllerConstructionFailDueToRequestHandlerNullPtr)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "RestController construction shall fail when request handler is null pointer.");
    ASSERT_DEATH(RestController rest_controller(nullptr, 8085, std::make_unique<crow::SimpleApp>()), "");
}

TEST_F(RestControllerTest, RestControllerConstructionFailDueToCrowAppNullPtr)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "RestController construction shall fail when crow app is null pointer.");
    RequestHandlerMockFactory request_handler_mock_factory;
    auto mock_request_handler = request_handler_mock_factory.Create();
    ASSERT_DEATH(RestController rest_controller(std::move(mock_request_handler), 8085, nullptr), "");
}

TEST_F(RestControllerTest, TestGetParameterGroupValuesPass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "verifies that GET /parameter_groups/{group}/values endpoint works successfully.");

    std::string expected_json = R"(
        {
            "Distance": 20,
            "Speed": 50.1,
            "ErrorActive": true,
            "Message": "This is an example message"
        }
    )";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterGroupValues(_)).WillOnce(Return(expected_json));
    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::OK);
    EXPECT_EQ(res.body, expected_json);
}

TEST_F(RestControllerTest, TestGetParameterGroupValuesFailsDueToParsingFailure)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that GET /parameter_groups/{group}/values endpoint returns internal server error status "
                   "when parsing failed.");

    using namespace score::config_management::config_provider;
    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterGroupValues(_))
        .WillOnce(Return(score::Unexpected{ConfigProviderError::kParsingFailed}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);
    EXPECT_EQ(res.code, crow::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(res.body, "JSON parsing failed");
}

TEST_F(RestControllerTest, TestGetParameterGroupValuesFailsDueToParamSetNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that GET /parameter_groups/{group}/values endpoint returns not found error status "
                   "parameter set is not found.");

    using namespace score::config_management::config_provider;
    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterGroupValues(_))
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kParameterSetNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameter set was not found");
}

TEST_F(RestControllerTest, TestGetParameterGroupValuesFailsDueToObjectCastingError)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that GET /parameter_groups/{group}/values endpoint returns internal server error status "
                   "when json object casting fails.");

    using namespace score::config_management::config_provider;
    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterGroupValues(_))
        .WillOnce(Return(score::Unexpected{ConfigProviderError::kObjectCastingError}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(res.body, "Failed to cast JSON to object instance.");
}

TEST_F(RestControllerTest, TestPutParameterGroupsValuesPass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description", "verifies that PUT /parameter_groups/{group}/values endpoint works successfully.");

    std::string input_json = R"(
        {
            "Distance": 20,
            "Speed": 50.1,
            "ErrorActive": true,
            "Message": "This is an example message"
        }
    )";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterGroupsValues(_, _));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::OK);
    EXPECT_EQ(res.body, "Values updated");
}

TEST_F(RestControllerTest, TestPutParameterGroupsValuesFailsDueToTimeout)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that PUT /parameter_groups/{group}/values endpoint returns internal server error when "
                   "timeout occurs.");

    std::string input_json = R"(
        {
            "Distance": 20,
            "Speed": 50.1,
            "ErrorActive": true,
            "Message": "This is an example message"
        }
    )";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterGroupsValues(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(CalibrationServerError::kTimedOut)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(res.body, "The operation timed out");
}

TEST_F(RestControllerTest, TestPutParameterGroupsValuesFailsDueToParamSetNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that PUT /parameter_groups/{group}/values endpoint returns not found error when "
                   "parameter set not found.");

    std::string input_json = R"(
        {
            "Distance": 20,
            "Speed": 50.1,
            "ErrorActive": true,
            "Message": "This is an example message"
        }
    )";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterGroupsValues(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParameterSetNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameter set not found");
}

TEST_F(RestControllerTest, TestPutParameterGroupsValuesFailsDueToParamsNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that PUT /parameter_groups/{group}/values endpoint returns not found error when "
                   "parameter set not found.");

    std::string input_json = R"(
        {
            "Distance": 20,
            "Speed": 50.1,
            "ErrorActive": true,
            "Message": "This is an example message"
        }
    )";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterGroupsValues(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParametersNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameters not found");
}

TEST_F(RestControllerTest, TestPutParameterGroupsValuesFailsDueToInvalidFormat)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that PUT /parameter_groups/{group}/values endpoint returns bad request when the input is "
                   "in invalid format.");

    std::string input_json = R"(
        {
            "Distance": 20,
            "Speed": 50.1,
            "ErrorActive": true,
            "Message": "This is an example message"

    )";  // Invalid JSON

    crow::request req;
    req.url = "/v1/parameter_groups/group/values";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::BAD_REQUEST);
    EXPECT_EQ(res.body, "Invalid JSON");
}

TEST_F(RestControllerTest, TestGetParameterValuePass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that GET /parameter_groups/{group}/parameters/{parameter_name}/value endpoint works successfully.");

    std::string expected_json = R"({
        "paramValue": {
            "value": "20"
        }
    })";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterValue(_, _)).WillOnce(Return(expected_json));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/paramvalue/value";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::OK);
    EXPECT_EQ(res.body, expected_json);
}

TEST_F(RestControllerTest, TestGetParameterValueFailsDueToParameterSetNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that GET /parameter_groups/{group}/parameters/{parameter_name}/value endpoint returns "
                   "not found error when parameter set is not found.");

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterValue(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kParameterSetNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/param_name/value";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameter set was not found");
}

TEST_F(RestControllerTest, TestGetParameterValueFailsDueToParameterNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that GET /parameter_groups/{group}/parameters/{parameter_name}/value endpoint returns "
                   "not found error when parameter is not found.");

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterValue(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kParameterNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/param_name/value";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameter name was not found in JSON");
}

TEST_F(RestControllerTest, TestGetParameterValueFailsDueToParsingFailure)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that GET /parameter_groups/{group}/parameters/{parameter_name}/value endpoint returns "
                   "internal server error when parsing fails.");

    using namespace score::config_management::config_provider;
    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetParameterValue(_, _))
        .WillOnce(Return(score::Unexpected{MakeError(ConfigProviderError::kParsingFailed)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/param_name/value";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(res.body, "JSON parsing failed");
}

TEST_F(RestControllerTest, TestPutParameterValuePass)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that PUT /parameter_groups/{group}/parameters/{parameter_name}/value endpoint works successfully.");

    std::string input_json = R"([
        { "parameter_name": "Distance", "value": "20" }
    ])";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterValue(_, _, _));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/Distance/value";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::OK);
    EXPECT_EQ(res.body, "Value updated");
}

TEST_F(RestControllerTest, TestPutParameterValueFailsDueToTimeout)
{
    RecordProperty("ASIL", "QM");
    RecordProperty("Description",
                   "verifies that PUT /parameter_groups/{group}/parameters/{parameter_name}/value endpoint returns bad "
                   "request when timeout occurs .");

    std::string input_json = R"([
        { "parameter_name": "Distance", "value": "20" }
    ])";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterValue(_, _, _))
        .WillOnce(Return(score::Unexpected{MakeError(CalibrationServerError::kTimedOut)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/Distance/value";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::BAD_REQUEST);
    EXPECT_EQ(res.body, "The operation timed out");
}

TEST_F(RestControllerTest, TestPutParameterValueFailsDueToParamSetNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that PUT /parameter_groups/{group}/parameters/{parameter_name}/value endpoint returns not found "
        "when parameter set is not found.");

    std::string input_json = R"([
        { "parameter_name": "Distance", "value": "20" }
    ])";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterValue(_, _, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParameterSetNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/Distance/value";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameter set not found");
}

TEST_F(RestControllerTest, TestPutParameterValueFailsDueToParameterNotFound)
{
    RecordProperty("ASIL", "QM");
    RecordProperty(
        "Description",
        "verifies that PUT /parameter_groups/{group}/parameters/{parameter_name}/value endpoint returns not found "
        "when parameter is not found.");

    std::string input_json = R"([
        { "parameter_name": "Distance", "value": "20" }
    ])";

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandlePutParameterValue(_, _, _))
        .WillOnce(Return(score::Unexpected{MakeError(UpdateParameterSetError::kParametersNotFound)}));

    crow::request req;
    req.url = "/v1/parameter_groups/group/parameters/Distance/value";
    req.body = input_json;
    req.method = crow::HTTPMethod::Put;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::NOT_FOUND);
    EXPECT_EQ(res.body, "Parameters not found");
}

TEST_F(RestControllerTest, TestGetAllCalibrationDeclarations)
{
    std::string expected_json = R"({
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

    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetDeclarations()).WillOnce(Return(expected_json));

    crow::request req;
    req.url = "/v1/parameter_groups/declarations";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::OK);
    EXPECT_EQ(res.body, expected_json);
}

TEST_F(RestControllerTest, TestGetAllDeclarationsFails)
{
    EXPECT_CALL(*mock_request_handler_raw_ptr_, HandleGetDeclarations)
        .WillOnce(Return(score::MakeUnexpected(score::json::Error::kUnknownError)));

    crow::request req;
    req.url = "/v1/parameter_groups/declarations";
    req.method = crow::HTTPMethod::Get;
    crow::response res;

    crow_app_raw_ptr_->handle_full(req, res);

    EXPECT_EQ(res.code, crow::status::INTERNAL_SERVER_ERROR);
    EXPECT_EQ(res.body, "Unknown Error");
}

}  // namespace
}  // namespace test
}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
