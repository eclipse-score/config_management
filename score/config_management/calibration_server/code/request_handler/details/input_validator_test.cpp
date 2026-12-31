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

#include "score/config_management/calibration_server/code/error/error.h"
#include "score/config_management/calibration_server/code/request_handler/details/input_validator_impl.h"

#include "score/json/i_json_parser_mock.h"
#include "score/json/json_parser.h"
#include "score/result/result.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <memory>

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

using ::testing::Unused;

const std::string kParamSetName = "parameter_set_name_Par";
const std::string kParameterName = "parameter_name";
constexpr std::string_view kParametersDeclarationFilePath{"./etc/parameter_declaration.json"};

class InputValidatorTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        json_parser_mock_ptr_ = new score::json::IJsonParserMock();
    }

    void TearDown() override
    {
        input_validator_.reset();
    }

    score::Result<void> GetVerifyParameterSetParametersResult(
        score::Result<score::json::Any>&& from_file_result,
        std::optional<score::json::Object>&& parameters_option = std::nullopt)
    {
        EXPECT_CALL(*json_parser_mock_ptr_, FromFile)
            .WillOnce(::testing::Return(testing::ByMove(std::move(from_file_result))));

        input_validator_ = std::make_shared<InputValidator>(
            kParametersDeclarationFilePath, std::shared_ptr<score::json::IJsonParser>{json_parser_mock_ptr_});
        const score::json::Object no_parameters{};
        return input_validator_->VerifyParameterSetParameters(
            kParamSetName, parameters_option.has_value() ? parameters_option.value() : no_parameters);
    }

    score::json::List GetParameterSetsDeclarationJson(std::string first_param_set_name,
                                                      std::string first_param_name = "parameter11",
                                                      std::uint64_t max = 10000,
                                                      std::uint64_t min = 0,
                                                      std::optional<std::vector<std::size_t>> dimensions = std::nullopt)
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

        if (dimensions.has_value())
        {
            score::json::List dimensions_object{};
            for (auto dimension : dimensions.value())
            {
                dimensions_object.emplace_back(score::json::Any{dimension});
            }
            param11_declaration_object["dimensions"] = score::json::Any{std::move(dimensions_object)};
        }

        score::json::Object axis_mapping_element{};
        axis_mapping_element["ref_parameter_name"] = score::json::Any{std::string{"ref_parameter_name"}};
        axis_mapping_element["axis"] = score::json::Any{std::string{"axis"}};

        score::json::List axis_mapping_list{};
        axis_mapping_list.emplace_back(std::move(axis_mapping_element));
        score::json::Object mc_support_object11{};
        mc_support_object11["axis_mapping"] = std::move(axis_mapping_list);
        mc_support_object11["characteristic"] = score::json::Any{std::string{"value"}};
        score::json::Object limits_object11{};
        limits_object11["max"] = score::json::Any{std::uint64_t{max}};
        limits_object11["min"] = score::json::Any{std::uint64_t{min}};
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

        // param set 2
        score::json::List param_set2_params{};
        score::json::Object param_set2_object{};

        score::json::Object param21_object{};
        param21_object["parameter_name"] = score::json::Any{std::string{"parameter12"}};
        score::json::Object param21_declaration_object{};
        param21_declaration_object["decription"] = score::json::Any{std::string{"param 1 declaration description"}};
        param21_declaration_object["data_type"] = score::json::Any{std::string{"float"}};
        param21_declaration_object["value"] = score::json::Any{1.5};
        param21_declaration_object["mc_support"] = score::json::Any{score::json::Object{}};
        param21_object["parameter_declaration"] = score::json::Any{std::move(param21_declaration_object)};
        param_set2_params.emplace_back(std::move(param21_object));

        score::json::Object param22_object{};
        param22_object["parameter_name"] = score::json::Any{std::string{"parameter22"}};
        score::json::Object param22_declaration_object{};
        param22_declaration_object["decription"] = score::json::Any{std::string{"param 2 declaration description"}};
        param22_declaration_object["value"] = score::json::Any{-2122.5505};
        param22_declaration_object["data_type"] = score::json::Any{std::string{"double"}};

        score::json::Object mc_support_object22{};
        mc_support_object22["characteristic"] = score::json::Any{std::string{"value"}};
        score::json::Object limits_object22{};
        limits_object22["max"] = 100000;
        mc_support_object22["limits"] = std::move(limits_object22);
        param22_declaration_object["mc_support"] = std::move(mc_support_object22);

        param22_object["parameter_declaration"] = score::json::Any{std::move(param22_declaration_object)};
        param_set2_params.emplace_back(std::move(param22_object));

        param_set2_object["parameter_group_name"] = score::json::Any{std::string{"parameter_set2_Par"}};
        param_set2_object["parameter_group_declaration"] = score::json::Any{std::move(param_set2_params)};
        result.emplace_back(std::move(param_set2_object));

        return result;
    }

    template <typename T>
    void ParameterNotSameType(std::string data_type, T updated_data)
    {
        score::json::List declaration_file_json{};
        score::json::Object param_set_params_declaration{};
        score::json::List parameter_group_declaration{};
        score::json::Object parameter_declaration_object{};
        score::json::Object internal_parameter_declaration{};
        score::json::Object mc_support_object{};
        internal_parameter_declaration["data_type"] = score::json::Any{data_type};
        internal_parameter_declaration["mc_support"] = score::json::Any{std::move(mc_support_object)};
        parameter_declaration_object["parameter_name"] = score::json::Any{std::string{kParameterName}};
        parameter_declaration_object["parameter_declaration"] =
            score::json::Any{std::move(internal_parameter_declaration)};
        parameter_group_declaration.emplace_back(score::json::Any{std::move(parameter_declaration_object)});
        param_set_params_declaration["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
        param_set_params_declaration["parameter_group_declaration"] =
            score::json::Any{std::move(parameter_group_declaration)};
        declaration_file_json.emplace_back(std::move(param_set_params_declaration));

        score::json::Object param_updated_data;
        param_updated_data[kParameterName] = score::json::Any{T{updated_data}};
        auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                            std::move(param_updated_data));
        ASSERT_FALSE(result);
        ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDataType);
    }

    template <typename T>
    void TestParameterMaxLimitFormat(std::string data_type, T max_data)
    {
        score::json::List declaration_file_json{};
        score::json::Object param_set_params_declaration{};
        score::json::List parameter_group_declaration{};
        score::json::Object parameter_declaration_object{};
        score::json::Object internal_parameter_declaration{};
        score::json::Object mc_support_object{};
        score::json::Object limits{};
        limits["max"] = score::json::Any{T{max_data}};
        mc_support_object["limits"] = std::move(limits);
        internal_parameter_declaration["data_type"] = score::json::Any{data_type};
        internal_parameter_declaration["mc_support"] = score::json::Any{std::move(mc_support_object)};
        parameter_declaration_object["parameter_name"] = score::json::Any{std::string{kParameterName}};
        parameter_declaration_object["parameter_declaration"] =
            score::json::Any{std::move(internal_parameter_declaration)};
        parameter_group_declaration.emplace_back(score::json::Any{std::move(parameter_declaration_object)});
        param_set_params_declaration["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
        param_set_params_declaration["parameter_group_declaration"] =
            score::json::Any{std::move(parameter_group_declaration)};
        declaration_file_json.emplace_back(std::move(param_set_params_declaration));

        score::json::Object param_updated_data;
        param_updated_data[kParameterName] = score::json::Any{double{1}};

        auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                            std::move(param_updated_data));
        ASSERT_FALSE(result);
        ASSERT_EQ(result.error(), CalibrationServerError::kParameterDeclarationInvalidFormat);
    }

    template <typename MaxType, typename MinType>
    void TestParameterMinLimitFormat(std::string data_type, MaxType max_data, MinType min_data)
    {

        score::json::List declaration_file_json{};
        score::json::Object param_set_params_declaration{};
        score::json::List parameter_group_declaration{};
        score::json::Object parameter_declaration_object{};
        score::json::Object internal_parameter_declaration{};
        score::json::Object mc_support_object{};
        score::json::Object limits{};
        limits["max"] = score::json::Any{MaxType{max_data}};
        limits["min"] = score::json::Any{MinType{min_data}};
        mc_support_object["limits"] = std::move(limits);
        internal_parameter_declaration["data_type"] = score::json::Any{data_type};
        internal_parameter_declaration["mc_support"] = score::json::Any{std::move(mc_support_object)};
        parameter_declaration_object["parameter_name"] = score::json::Any{std::string{kParameterName}};
        parameter_declaration_object["parameter_declaration"] =
            score::json::Any{std::move(internal_parameter_declaration)};
        parameter_group_declaration.emplace_back(score::json::Any{std::move(parameter_declaration_object)});
        param_set_params_declaration["parameter_group_name"] = score::json::Any{std::string{kParamSetName}};
        param_set_params_declaration["parameter_group_declaration"] =
            score::json::Any{std::move(parameter_group_declaration)};
        declaration_file_json.emplace_back(std::move(param_set_params_declaration));

        score::json::Object param_updated_data;
        param_updated_data[kParameterName] = score::json::Any{MaxType{max_data}};

        auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                            std::move(param_updated_data));
        ASSERT_FALSE(result);
        ASSERT_EQ(result.error(), CalibrationServerError::kParameterDeclarationInvalidFormat);
    }
    std::shared_ptr<InputValidator> input_validator_;
    score::json::IJsonParserMock* json_parser_mock_ptr_;
};

TEST_F(InputValidatorTest, TestParameterDeclarationFileNotJson)
{
    auto result = GetVerifyParameterSetParametersResult(
        score::Unexpected{MakeError(CalibrationServerError::kDeclarationFileMalformed)});
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kParameterDeclarationInvalidFormat);
}

TEST_F(InputValidatorTest, TestParameterDeclarationFileDataNotJsonList)
{
    score::json::Object declaration_file_json{};
    score::json::List params{};
    params.emplace_back(score::json::Any{std::string{kParamSetName}});
    declaration_file_json[kParameterName] = std::move(params);

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)});
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kParameterDeclarationInvalidFormat);
}

TEST_F(InputValidatorTest, TestUpdatedParameterSetNotFound)
{
    std::string not_found_set{"not_found_set_Par"};
    auto declaration_file_json = GetParameterSetsDeclarationJson(not_found_set);

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)});
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kParameterSetNotFound);
}

TEST_F(InputValidatorTest, TestParameterNotFound)
{
    auto declaration_file_json = GetParameterSetsDeclarationJson(kParamSetName);

    score::json::Object param_updated_data;
    param_updated_data["parameter_name_not_found"] = score::json::Any{double{1}};

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kParameterNotFound);
}

TEST_F(InputValidatorTest, TestParameterNotDoubleType)
{
    ParameterNotSameType<std::string>("double", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotFloatType)
{
    ParameterNotSameType<std::string>("float", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotUint8Type)
{
    ParameterNotSameType<std::string>("uint8", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotUint16Type)
{
    ParameterNotSameType<std::string>("uint16", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotUint32Type)
{
    ParameterNotSameType<std::string>("uint32", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotUint64Type)
{
    ParameterNotSameType<std::string>("uint64", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotInt8Type)
{
    ParameterNotSameType<std::string>("int8", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotInt16Type)
{
    ParameterNotSameType<std::string>("int16", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotInt32Type)
{
    ParameterNotSameType<std::string>("int32", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotInt64Type)
{
    ParameterNotSameType<std::string>("int64", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterNotBooleanType)
{
    ParameterNotSameType<std::string>("boolean", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForUint)
{
    TestParameterMaxLimitFormat<std::string>("uint64", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForDoubleTypes)
{
    TestParameterMaxLimitFormat<std::string>("double", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForFloatTypes)
{
    TestParameterMaxLimitFormat<std::string>("float", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForInt8)
{
    TestParameterMaxLimitFormat<std::string>("int8", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForInt16)
{
    TestParameterMaxLimitFormat<std::string>("int16", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForInt32)
{
    TestParameterMaxLimitFormat<std::string>("int32", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForInt64)
{
    TestParameterMaxLimitFormat<std::string>("int64", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForUint8)
{
    TestParameterMaxLimitFormat<std::string>("uint8", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForUint16)
{
    TestParameterMaxLimitFormat<std::string>("uint16", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForUint32)
{
    TestParameterMaxLimitFormat<std::string>("uint32", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForUint64)
{
    TestParameterMaxLimitFormat<std::string>("uint64", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitFormatForBoolean)
{
    TestParameterMaxLimitFormat<std::string>("boolean", "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForDouble)
{
    TestParameterMinLimitFormat<double, std::string>("double", 2.5, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForFloat)
{
    TestParameterMinLimitFormat<float, std::string>("float", 2.5, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForUint8)
{
    TestParameterMinLimitFormat<uint8_t, std::string>("uint8", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForUint16)
{
    TestParameterMinLimitFormat<uint16_t, std::string>("uint16", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForUint32)
{
    TestParameterMinLimitFormat<uint32_t, std::string>("uint32", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForUint64)
{
    TestParameterMinLimitFormat<uint64_t, std::string>("uint64", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForInt8)
{
    TestParameterMinLimitFormat<int8_t, std::string>("int8", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForInt16)
{
    TestParameterMinLimitFormat<int16_t, std::string>("int16", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForInt32)
{
    TestParameterMinLimitFormat<int32_t, std::string>("int32", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForInt64)
{
    TestParameterMinLimitFormat<int64_t, std::string>("int64", 2, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMinLimitFormatForBoolean)
{
    TestParameterMinLimitFormat<bool, std::string>("boolean", true, "invalid data type");
}

TEST_F(InputValidatorTest, TestParameterMaxLimitExceded)
{
    uint64_t max{1000};

    auto declaration_file_json = GetParameterSetsDeclarationJson(kParamSetName, kParameterName, max);

    score::json::Object param_updated_data;
    param_updated_data[kParameterName] = score::json::Any{uint64_t{max + 1}};
    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterOutOfRange);
}

TEST_F(InputValidatorTest, TestParameterMinLimitExceded)
{
    uint64_t min{1};
    auto declaration_file_json = GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 10000, min);

    score::json::Object param_updated_data;
    param_updated_data[kParameterName] = score::json::Any{uint64_t{min - 1}};
    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterOutOfRange);
}

TEST_F(InputValidatorTest, TestParameterArrayWithNoElementsSkippedInParsing)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{});
    score::json::Object param_updated_data;
    param_updated_data[kParameterName] = score::json::Any{uint64_t{1}};

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kParameterNotFound);
}

TEST_F(InputValidatorTest, TestParameterExpectedToBe1DArray)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2});

    score::json::Object param_updated_data;
    // wrong data format, because it expected to be [x,x]
    param_updated_data[kParameterName] = score::json::Any{uint64_t{1}};

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDataType);
}

TEST_F(InputValidatorTest, TestParameterExpectedToBe1DArrayWith2Elements)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2});

    score::json::Object param_updated_data;
    // wrong data size, because it expected to be [x,x]
    score::json::List param_data_list;
    param_data_list.emplace_back(score::json::Any{uint64_t{1}});
    param_updated_data[kParameterName] = std::move(param_data_list);

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDimensions);
}

TEST_F(InputValidatorTest, TestParameter1DNotFormattedWithUint)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2});

    score::json::Object param_updated_data;
    // wrong data size, because it expected to be [x,x]
    score::json::List param_data_list;
    param_data_list.emplace_back(score::json::Any{std::string{"wrong data"}});
    param_data_list.emplace_back(score::json::Any{uint64_t{1}});
    param_updated_data[kParameterName] = std::move(param_data_list);
    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDataType);
}

TEST_F(InputValidatorTest, TestParameterExpectedToBe2DArray)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2, 2});
    score::json::Object param_updated_data;
    // wrong data format, because it expected to be [[x, x], [x, x]]
    param_updated_data[kParameterName] = score::json::Any{uint64_t{1}};
    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDataType);
}

TEST_F(InputValidatorTest, TestParameterExpectedToBe2DArrayWith2x2Elements)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2, 2});
    score::json::Object param_updated_data;
    // wrong data format, because it expected to be [[x, x], [x, x]]
    // array of two elements
    score::json::List param_data_list;
    score::json::List inner_list;
    inner_list.emplace_back(score::json::Any{uint64_t{1}});
    inner_list.emplace_back(score::json::Any{uint64_t{2}});
    param_data_list.emplace_back(score::json::Any{std::move(inner_list)});
    param_updated_data[kParameterName] = std::move(param_data_list);

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDimensions);
}

TEST_F(InputValidatorTest, TestParameterExpectedToBe2DArrayWith2x2UintElements)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2, 2});
    score::json::Object param_updated_data;
    // wrong data format, because it expected to be [[x, x], [x, x]]
    // array of two elements
    score::json::List param_data_list;
    score::json::List inner_list2;
    score::json::List inner_list1;
    inner_list1.emplace_back(score::json::Any{std::string{"wrong data"}});
    inner_list1.emplace_back(score::json::Any{uint64_t{3}});
    param_data_list.emplace_back(score::json::Any{std::move(inner_list1)});
    inner_list2.emplace_back(score::json::Any{uint64_t{1}});
    inner_list2.emplace_back(score::json::Any{uint64_t{2}});
    param_data_list.emplace_back(score::json::Any{std::move(inner_list2)});
    param_updated_data[kParameterName] = std::move(param_data_list);

    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_FALSE(result);
    ASSERT_EQ(result.error(), CalibrationServerError::kInputParameterWrongDataType);
}

TEST_F(InputValidatorTest, VerifyValid2DArray)
{
    auto declaration_file_json =
        GetParameterSetsDeclarationJson(kParamSetName, kParameterName, 1000, 0, std::vector<std::size_t>{2, 2});

    score::json::Object param_updated_data;
    // wrong data format, because it expected to be [[x, x], [x, x]]
    // array of two elements
    score::json::List param_data_list;
    score::json::List inner_list2;
    score::json::List inner_list1;
    inner_list1.emplace_back(score::json::Any{uint64_t{4}});
    inner_list1.emplace_back(score::json::Any{uint64_t{3}});
    param_data_list.emplace_back(score::json::Any{std::move(inner_list1)});
    inner_list2.emplace_back(score::json::Any{uint64_t{1}});
    inner_list2.emplace_back(score::json::Any{uint64_t{2}});
    param_data_list.emplace_back(score::json::Any{std::move(inner_list2)});
    param_updated_data[kParameterName] = std::move(param_data_list);
    auto result = GetVerifyParameterSetParametersResult(score::json::Any{std::move(declaration_file_json)},
                                                        std::move(param_updated_data));
    ASSERT_TRUE(result);
}
}  // namespace
}  // namespace test
}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
