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

#include "score/config_management/calibration_server/code/request_handler/details/input_validator_impl.h"

#include "score/config_management/calibration_server/code/error/error.h"

#include "score/json/json_serializer.h"

namespace score
{
namespace config_management
{
namespace calibration_server
{

namespace
{
struct Limits
{
    std::optional<score::json::Any> max;
    std::optional<score::json::Any> min;
};
// Suppress "AUTOSAR C++14 A18-9-4", the rule states: An argument to std::forward shall not be subsequently used.
// In SCORE_STRUCT_VISITABLE We don't use arguments after forwarding
// coverity[autosar_cpp14_a18_9_4_violation]
SCORE_STRUCT_VISITABLE(Limits, max, min)

struct McSupport
{
    std::optional<Limits> limits;
};
// Suppress "AUTOSAR C++14 A18-9-4", the rule states: An argument to std::forward shall not be subsequently used.
// In SCORE_STRUCT_VISITABLE We don't use arguments after forwarding
// coverity[autosar_cpp14_a18_9_4_violation]
SCORE_STRUCT_VISITABLE(McSupport, limits)

struct ParameterDeclaration
{
    std::string data_type{};
    McSupport mc_support{};
    std::optional<std::vector<size_t>> dimensions;
};
// Suppress "AUTOSAR C++14 A18-9-4", the rule states: An argument to std::forward shall not be subsequently used.
// In SCORE_STRUCT_VISITABLE We don't use arguments after forwarding
// coverity[autosar_cpp14_a18_9_4_violation]
SCORE_STRUCT_VISITABLE(ParameterDeclaration, data_type, mc_support, dimensions)

struct ParameterDeclarationObject
{
    std::string parameter_name{};
    ParameterDeclaration parameter_declaration{};
};
// Suppress "AUTOSAR C++14 A18-9-4", the rule states: An argument to std::forward shall not be subsequently used.
// In SCORE_STRUCT_VISITABLE We don't use arguments after forwarding
// coverity[autosar_cpp14_a18_9_4_violation]
SCORE_STRUCT_VISITABLE(ParameterDeclarationObject, parameter_name, parameter_declaration)

struct ParameterSetDeclaration
{
    std::string parameter_group_name{};
    std::vector<ParameterDeclarationObject> parameter_group_declaration{};
};
// Suppress "AUTOSAR C++14 A18-9-4", the rule states: An argument to std::forward shall not be subsequently used.
// In SCORE_STRUCT_VISITABLE We don't use arguments after forwarding
// coverity[autosar_cpp14_a18_9_4_violation]
SCORE_STRUCT_VISITABLE(ParameterSetDeclaration, parameter_group_name, parameter_group_declaration)

}  // namespace

InputValidator::InputValidator(std::string_view declaration_file_path,
                               std::shared_ptr<score::json::IJsonParser> json_parser)
    : json_parser_{std::move(json_parser)},
      declaration_data_{std::unordered_map<std::string, std::unordered_map<std::string, ParameterDeclarationData>>{}},
      declaration_data_initialization_status_{false}
{
    declaration_data_initialization_status_ = LoadDeclarationData(declaration_file_path);
}

bool InputValidator::LoadDeclarationData(std::string_view declaration_file_path)
{
    // "FromFile" is a banned function based on broken_link_c/issue/6576406.
    // It's allowed in case it is ensured that the file won't be corrupted.
    // The file used here is "etc/parameter_declaration.json", which is saved under
    // '/opt/CalibrationServer/' folder. '/opt' folder is protected by qtsafefs guarantees.
    // NOLINTNEXTLINE(score-banned-function): See above
    auto param_set_declarations_result = json_parser_->FromFile(declaration_file_path);
    if (!param_set_declarations_result.has_value())
    {
        score::mw::log::LogError() << "InputValidator::" << __func__
                                   << " - Failed to parse parameter sets declaration file with error:"
                                   << param_set_declarations_result.error().Message();
        return false;
    }
    auto param_sets_declarations_list_result{score::json::FromJsonAny<std::vector<ParameterSetDeclaration>>(
        std::move(param_set_declarations_result.value()))};
    if (!param_sets_declarations_list_result.has_value())
    {
        score::mw::log::LogError()
            << "InputValidator::" << __func__
            << " - Failed to parse parameter set declaration file as a parameter set declaration list with error:"
            << param_sets_declarations_list_result.error().Message();
        return false;
    }

    for (auto& param_set_declaration : param_sets_declarations_list_result.value())
    {
        const auto& parameter_group_name = param_set_declaration.parameter_group_name;
        std::ignore = declaration_data_.emplace(parameter_group_name,
                                                std::unordered_map<std::string, ParameterDeclarationData>{});
        for (auto& [parameter_name, parameter_declaration] : param_set_declaration.parameter_group_declaration)
        {
            // if dimensions is not found so this means the parameter is not an array type
            std::optional<std::size_t> first_dimension = std::nullopt;
            std::optional<std::size_t> second_dimension = std::nullopt;
            if (!ParseDimensions(parameter_declaration.dimensions, first_dimension, second_dimension))
            {
                continue;
            }

            std::optional<score::json::Any> max_value = std::nullopt;
            std::optional<score::json::Any> min_value = std::nullopt;
            if (parameter_declaration.mc_support.limits.has_value())
            {
                max_value = std::move(parameter_declaration.mc_support.limits.value().max);
                min_value = std::move(parameter_declaration.mc_support.limits.value().min);
            }

            std::ignore = declaration_data_[parameter_group_name].emplace(
                parameter_name,
                ParameterDeclarationData{std::move(parameter_declaration.data_type),
                                         std::move(first_dimension),
                                         std::move(second_dimension),
                                         std::move(max_value),
                                         std::move(min_value)});
        }
    }

    return true;
}

bool InputValidator::ParseDimensions(const std::optional<std::vector<size_t>>& dimensions_list_option,
                                     std::optional<std::size_t>& first_dimension,
                                     std::optional<std::size_t>& second_dimension) const
{
    if (dimensions_list_option.has_value())
    {
        const auto& dimensions_list = dimensions_list_option.value();
        if (dimensions_list.size() == 1)
        {

            first_dimension = dimensions_list[0];
        }
        else if (dimensions_list.size() == 2)
        {
            first_dimension = dimensions_list[0];
            second_dimension = dimensions_list[1];
        }
        else
        {
            score::mw::log::LogWarn() << "InputValidator::" << __func__
                                      << " - unexpected dimension size, with size:" << dimensions_list.size();
            return false;
        }
    }
    return true;
}

score::Result<void> InputValidator::ValidateParameterData2DArray(
    const ParameterDeclarationData& parameter_declaration_data,
    const score::json::Any& input_param,
    const std::string& input_param_name,
    const std::size_t first_dimension,
    const std::size_t second_dimension) const
{
    const auto json_list_result = input_param.As<score::json::List>();
    if (!json_list_result.has_value())
    {
        score::mw::log::LogError() << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                                   << "has invalid data format" << "with error: " << json_list_result.error().Message()
                                   << "and it's expected to be array";
        return score::Unexpected{MakeError(CalibrationServerError::kInputParameterWrongDataType)};
    }

    const auto& json_list = json_list_result.value().get();
    if (json_list.size() != first_dimension)
    {
        score::mw::log::LogError() << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                                   << "has invalid data format" << "and it's expected to be list with size"
                                   << first_dimension << "but found list with size" << json_list.size();
        return score::Unexpected{MakeError(CalibrationServerError::kInputParameterWrongDimensions)};
    }

    for (const auto& inner_element : json_list)
    {
        if (const auto result = ValidateParameterData1DArray(
                parameter_declaration_data, inner_element, input_param_name, second_dimension);
            !result.has_value())
        {
            return score::Unexpected{result.error()};
        }
    }

    return {};
}

score::Result<void> InputValidator::ValidateParameterData1DArray(
    const ParameterDeclarationData& parameter_declaration_data,
    const score::json::Any& input_param,
    const std::string& input_param_name,
    const std::size_t dimension) const
{
    const auto json_list_result = input_param.As<score::json::List>();
    if (!json_list_result.has_value())
    {
        score::mw::log::LogError() << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                                   << "has invalid data format" << "with error: " << json_list_result.error().Message()
                                   << "and it's expected to be array";
        return score::Unexpected{MakeError(CalibrationServerError::kInputParameterWrongDataType)};
    }

    const auto& json_list = json_list_result.value().get();
    if (json_list.size() != dimension)
    {
        score::mw::log::LogError() << "InputValidator::" << __func__ << "Parameter with name:" << input_param_name
                                   << "has invalid data format" << "and it's expected to be list with size" << dimension
                                   << "but found list with size" << json_list.size();
        return score::Unexpected{MakeError(CalibrationServerError::kInputParameterWrongDimensions)};
    }

    for (const auto& json_list_element : json_list)
    {
        if (const auto result = ValidateParameterData(parameter_declaration_data, json_list_element, input_param_name);
            !result.has_value())
        {
            return score::Unexpected{result.error()};
        }
    }

    return {};
}

score::Result<void> InputValidator::ValidateParameterData(const ParameterDeclarationData& parameter_declaration_data,
                                                          const score::json::Any& input_param,
                                                          const std::string& input_param_name) const
{
    if (parameter_declaration_data.data_type == "double")
    {
        return ValidateParameterAs<double>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "float")
    {
        return ValidateParameterAs<float>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "int8")
    {
        return ValidateParameterAs<std::int8_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "int16")
    {
        return ValidateParameterAs<std::int16_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "int32")
    {
        return ValidateParameterAs<std::int32_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "int64")
    {
        return ValidateParameterAs<std::int64_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "uint8")
    {
        return ValidateParameterAs<std::uint8_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "uint16")
    {
        return ValidateParameterAs<std::uint16_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "uint32")
    {
        return ValidateParameterAs<std::uint32_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "uint64")
    {
        return ValidateParameterAs<std::uint64_t>(parameter_declaration_data, input_param, input_param_name);
    }
    if (parameter_declaration_data.data_type == "boolean")
    {
        return ValidateParameterAs<bool>(parameter_declaration_data, input_param, input_param_name);
    }

    return {};
}

score::Result<void> InputValidator::VerifyParameterSetParameters(const std::string& parameter_set_name,
                                                                 const score::json::Object& parameters) const
{
    if (!declaration_data_initialization_status_)
    {
        return score::Unexpected{MakeError(CalibrationServerError::kParameterDeclarationInvalidFormat)};
    }

    auto param_set_declaration_iter = declaration_data_.find(parameter_set_name);
    if (param_set_declaration_iter == declaration_data_.end())
    {
        score::mw::log::LogError() << "InputValidator::" << __func__ << "Parameter set with name:" << parameter_set_name
                                   << "is not found";
        return score::Unexpected{MakeError(CalibrationServerError::kParameterSetNotFound)};
    }

    for (const auto& input_param_pair : parameters)
    {
        const std::string input_param_name{input_param_pair.first.GetAsStringView().data(),
                                           input_param_pair.first.GetAsStringView().size()};
        auto declaration_param_iter = param_set_declaration_iter->second.find(input_param_name);
        if (declaration_param_iter == param_set_declaration_iter->second.end())
        {
            score::mw::log::LogError() << "InputValidator::" << __func__
                                       << "Parameter set with name:" << parameter_set_name
                                       << "doesn't have parameter with name" << input_param_name;
            return score::Unexpected{MakeError(CalibrationServerError::kParameterNotFound)};
        }

        // if the param is not a list
        if ((!declaration_param_iter->second.first_dimension.has_value()) &&
            (!declaration_param_iter->second.second_dimension.has_value()))
        {
            if (const auto result =
                    ValidateParameterData(declaration_param_iter->second, input_param_pair.second, input_param_name);
                !result.has_value())
            {
                return score::Unexpected{result.error()};
            }
        }
        // 1D array
        else if (declaration_param_iter->second.first_dimension.has_value() &&
                 (!declaration_param_iter->second.second_dimension.has_value()))
        {
            if (const auto result =
                    ValidateParameterData1DArray(declaration_param_iter->second,
                                                 input_param_pair.second,
                                                 input_param_name,
                                                 declaration_param_iter->second.first_dimension.value());
                !result.has_value())
            {
                return score::Unexpected{result.error()};
            }
        }
        // should be 2D array
        else
        {
            if (const auto result =
                    ValidateParameterData2DArray(declaration_param_iter->second,
                                                 input_param_pair.second,
                                                 input_param_name,
                                                 declaration_param_iter->second.first_dimension.value(),
                                                 declaration_param_iter->second.second_dimension.value());
                !result.has_value())
            {
                return score::Unexpected{result.error()};
            }
        }
    }

    return {};
}

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
