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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_INPUT_VALIDATOR_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_INPUT_VALIDATOR_IMPL_H

#include "score/config_management/calibration_server/code/error/error.h"

#include "score/json/json_parser.h"
#include "score/mw/log/logging.h"
#include "score/result/result.h"

#include <optional>
#include <string_view>
#include <unordered_map>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class InputValidator final
{
  public:
    explicit InputValidator(
        std::string_view declaration_file_path,
        std::shared_ptr<score::json::IJsonParser> json_parser = std::make_shared<score::json::JsonParser>());
    ~InputValidator() = default;
    InputValidator(InputValidator&&) = delete;
    InputValidator(const InputValidator&) = delete;

    InputValidator& operator=(InputValidator&&) & = delete;
    InputValidator& operator=(const InputValidator&) & = delete;

    score::Result<void> VerifyParameterSetParameters(const std::string& parameter_set_name,
                                                     const score::json::Object& parameters) const;

  private:
    struct ParameterDeclarationData
    {
        std::string data_type;
        // for array type
        std::optional<std::size_t> first_dimension;
        std::optional<std::size_t> second_dimension;
        std::optional<score::json::Any> max;
        std::optional<score::json::Any> min;
    };

    bool LoadDeclarationData(std::string_view declaration_file_path);
    score::Result<void> ValidateParameterData(const ParameterDeclarationData& parameter_declaration_data,
                                              const score::json::Any& input_param,
                                              const std::string& input_param_name) const;
    template <typename T>
    score::Result<void> ValidateParameterAs(const ParameterDeclarationData& parameter_declaration_data,
                                            const score::json::Any& input_param,
                                            const std::string& input_param_name) const
    {
        auto value_result = input_param.As<T>();
        if (!value_result.has_value())
        {
            score::mw::log::LogError() << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                                       << "has invalid data format" << "with error: " << value_result.error().Message()
                                       << "and it's expected to be" << parameter_declaration_data.data_type;
            return score::Unexpected{MakeError(CalibrationServerError::kInputParameterWrongDataType)};
        }

        return ValidateParameterDataLimit(parameter_declaration_data, value_result.value(), input_param_name);
    }

    template <typename T>
    score::Result<void> ValidateParameterDataLimit(const ParameterDeclarationData& parameter_declaration_data,
                                                   const T input_param,
                                                   const std::string& input_param_name) const
    {
        if (parameter_declaration_data.max.has_value())
        {
            auto max_result = parameter_declaration_data.max.value().As<T>();
            if (!max_result.has_value())
            {
                score::mw::log::LogError()
                    << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                    << "has invalid max format" << "with error: " << max_result.error().Message()
                    << "and it's expected to be in type" << parameter_declaration_data.data_type;
                return score::Unexpected{MakeError(CalibrationServerError::kParameterDeclarationInvalidFormat)};
            }

            if (max_result.value() < input_param)
            {
                score::mw::log::LogError()
                    << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                    << "and value: " << input_param << "exceeds limits"
                    << "and it's expected to be in less than or equal: " << max_result.value();
                return score::Unexpected{MakeError(CalibrationServerError::kInputParameterOutOfRange)};
            }
        }

        if (parameter_declaration_data.min.has_value())
        {
            auto min_result = parameter_declaration_data.min.value().As<T>();
            if (!min_result.has_value())
            {
                score::mw::log::LogError()
                    << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                    << "has invalid min format" << "with error: " << min_result.error().Message()
                    << "and it's expected to be in type" << parameter_declaration_data.data_type;
                return score::Unexpected{MakeError(CalibrationServerError::kParameterDeclarationInvalidFormat)};
            }

            if (min_result.value() > input_param)
            {
                score::mw::log::LogError()
                    << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                    << "and value: " << input_param << "exceeds limits"
                    << "and it's expected to be in more than or equal: " << min_result.value();
                return score::Unexpected{MakeError(CalibrationServerError::kInputParameterOutOfRange)};
            }
        }

        return {};
    }

    bool ParseDimensions(const std::optional<std::vector<size_t>>& dimensions_list_option,
                         std::optional<std::size_t>& first_dimension,
                         std::optional<std::size_t>& second_dimension) const;
    score::Result<void> ValidateParameterData1DArray(const ParameterDeclarationData& parameter_declaration_data,
                                                     const score::json::Any& input_param,
                                                     const std::string& input_param_name,
                                                     const std::size_t dimension) const;
    score::Result<void> ValidateParameterData2DArray(const ParameterDeclarationData& parameter_declaration_data,
                                                     const score::json::Any& input_param,
                                                     const std::string& input_param_name,
                                                     const std::size_t first_dimension,
                                                     const std::size_t second_dimension) const;

    std::shared_ptr<score::json::IJsonParser> json_parser_;
    // { {"param_set_name": {"parameter_name": {"data_type": "int8", "first_dimension": 3, "second_dimension": 4}} } }
    using ParameterSetDeclarationData = std::unordered_map<std::string, ParameterDeclarationData>;
    std::unordered_map<std::string, ParameterSetDeclarationData> declaration_data_;
    bool declaration_data_initialization_status_;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_INPUT_VALIDATOR_IMPL_H
