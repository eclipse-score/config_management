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
#include "score/config_management/calibration_server/code/request_handler/details/log_updated_parameters_handler_impl.h"

#include "score/json/json_parser.h"
#include "score/json/json_writer.h"

#include <sstream>

namespace score
{
namespace config_management
{
namespace calibration_server
{
namespace
{

constexpr std::string_view kParametersDeclarationFilePath{"./etc/parameter_declaration.json"};
constexpr std::chrono::milliseconds kConfigProviderResponseTimeout{1000};
}  // namespace

RequestHandler::RequestHandler(std::unique_ptr<IConfigCalibrationProxy> config_calibration,
                               score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider,
                               std::string parameter_set_suffix,
                               std::unique_ptr<config_management::ParameterSetJsonSerializer> json_serializer,
                               std::unique_ptr<score::filesystem::IFileFactory> file_factory,
                               std::shared_ptr<score::json::IJsonParser> json_parser,
                               std::shared_ptr<score::json::IJsonWriter> json_writer,
                               const std::chrono::milliseconds cyclic_logging_delay_ms)
    : IRequestHandler(),
      config_calibration_{std::move(config_calibration)},
      config_provider_{std::move(config_provider)},
      file_factory_{std::move(file_factory)},
      input_validator_{kParametersDeclarationFilePath, json_parser},
      json_parser_{std::move(json_parser)},
      updated_parameters_{},
      new_updated_parameters_{false},
      updated_parameters_mutex_{},
      parameter_set_suffix_{std::move(parameter_set_suffix)},
      json_serializer_{std::move(json_serializer)},
      log_updated_parameters_worker_thread_{LogUpdatedParametersHandler(updated_parameters_,
                                                                        new_updated_parameters_,
                                                                        updated_parameters_mutex_,
                                                                        cyclic_logging_delay_ms,
                                                                        std::move(json_writer))}
{
    score::mw::log::LogInfo() << "RequestHandler::" << __func__;
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD((config_calibration_ != nullptr) && (config_provider_ != nullptr) && (file_factory_ != nullptr) &&
                   (json_serializer_ != nullptr));
}

RequestHandler::~RequestHandler()
{
    if (log_updated_parameters_worker_thread_.joinable())  // LCOV_EXCL_BR_LINE : False not reachable.
                                                           // Thread is always initialized
                                                           // Never runs in detached state
    {
        std::ignore = log_updated_parameters_worker_thread_.request_stop();
        log_updated_parameters_worker_thread_.join();
    }
}

score::Result<score::json::Object> RequestHandler::ParseParameterGroupValues(const std::string& value) const
{
    auto parsing_result = json_parser_->FromBuffer(value);
    if (!parsing_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << " Failed to parse updated data to json with error: "
                                   << parsing_result.error().Message();
        return score::Unexpected{parsing_result.error()};
    }

    auto object_result = parsing_result.value().As<score::json::Object>();
    if (!object_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << " Failed to parse updated data to json Object with error: "
                                   << object_result.error().Message();
        return score::Unexpected{object_result.error()};
    }
    return score::json::Object{std::move(object_result.value().get())};
}

score::Result<score::json::Object> RequestHandler::ParseParameterValue(const std::string& parameter_name,
                                                                       const std::string& value) const
{
    auto parsing_result = json_parser_->FromBuffer(value);
    if (!parsing_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__ << " Failed to parse value of parameter "
                                   << parameter_name << " with error: " << parsing_result.error().Message();
        return score::Unexpected{parsing_result.error()};
    }

    score::json::Object parameters{};
    parameters[parameter_name] = std::move(parsing_result.value());
    return parameters;
}

score::Result<std::string> RequestHandler::SerializeParameters(const score::json::Object& parameters) const
{
    const auto payload = json_serializer_->SerializeParameters(parameters);
    if (!payload.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << " Parameters do not follow the IPC JSON contract: " << payload.error();
        return score::Unexpected{payload.error()};
    }
    return std::string{payload.value().data(), payload.value().size()};
}

// The suffix is an integrator-specific declaration-name convention, configured per deployment.
score::Result<std::string> RequestHandler::RemoveParameterSetSuffix(
    const std::string& calibration_parameter_set_name) const
{
    if (parameter_set_suffix_.empty())
    {
        return calibration_parameter_set_name;
    }

    if (calibration_parameter_set_name.size() <= parameter_set_suffix_.size() ||
        calibration_parameter_set_name.substr(calibration_parameter_set_name.size() - parameter_set_suffix_.size()) !=
            parameter_set_suffix_)
    {
        return score::Unexpected{MakeError(CalibrationServerError::kInvalidInput)};
    }

    return calibration_parameter_set_name.substr(0,
                                                 calibration_parameter_set_name.size() - parameter_set_suffix_.size());
}

score::Result<void> RequestHandler::HandlePutParameterValue(const std::string& calibration_parameter_set_name,
                                                            const std::string& parameter_name,
                                                            const std::string& value) noexcept
{
    const auto parameter_set_name_result = RemoveParameterSetSuffix(calibration_parameter_set_name);
    if (!parameter_set_name_result.has_value())
    {
        return score::Unexpected{parameter_set_name_result.error()};
    }
    const auto& parameter_set_name_without_suffix = parameter_set_name_result.value();

    if (parameter_name.empty() || value.empty())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__ << " Received empty string.";
        return score::Unexpected{MakeError(CalibrationServerError::kInvalidInput)};
    }

    auto parameters = ParseParameterValue(parameter_name, value);
    if (!parameters.has_value())
    {
        return score::Unexpected{parameters.error()};
    }

    if (const auto& result =
            input_validator_.VerifyParameterSetParameters(calibration_parameter_set_name, parameters.value());
        !result.has_value())
    {
        return score::Unexpected{result.error()};
    }

    const auto parameter_set = SerializeParameters(parameters.value());
    if (!parameter_set.has_value())
    {
        return score::Unexpected{parameter_set.error()};
    }

    std::ignore = config_provider_->OnChangedParameterSet(
        parameter_set_name_without_suffix, [](std::shared_ptr<const config_provider::ParameterSet>) noexcept {});

    auto update_param_set_result =
        config_calibration_->UpdateParameterSet(parameter_set_name_without_suffix, parameter_set.value());
    if (!update_param_set_result.has_value())
    {
        return score::Unexpected{update_param_set_result.error()};
    }
    auto check_parameter_set_updates_result = config_provider_->CheckParameterSetUpdates();
    if (!check_parameter_set_updates_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__ << " Couldn't check parameter set updates";
    }

    UpdateParameterSetCache(std::move(parameters.value()));
    return {};
}

score::Result<void> RequestHandler::HandlePutParameterGroupsValues(const std::string& calibration_parameter_set_name,
                                                                   const std::string& value) noexcept
{
    const auto parameter_set_name_result = RemoveParameterSetSuffix(calibration_parameter_set_name);
    if (!parameter_set_name_result.has_value())
    {
        return score::Unexpected{parameter_set_name_result.error()};
    }
    const auto& parameter_set_name_without_suffix = parameter_set_name_result.value();

    auto parameters = ParseParameterGroupValues(value);
    if (!parameters.has_value())
    {
        return score::Unexpected{parameters.error()};
    }

    if (const auto& result =
            input_validator_.VerifyParameterSetParameters(calibration_parameter_set_name, parameters.value());
        !result.has_value())
    {
        return score::Unexpected{result.error()};
    }

    const auto parameter_set = SerializeParameters(parameters.value());
    if (!parameter_set.has_value())
    {
        return score::Unexpected{parameter_set.error()};
    }

    std::ignore = config_provider_->OnChangedParameterSet(
        parameter_set_name_without_suffix, [](std::shared_ptr<const config_provider::ParameterSet>) noexcept {});

    auto update_param_set_result =
        config_calibration_->UpdateParameterSet(parameter_set_name_without_suffix, parameter_set.value());
    if (!update_param_set_result.has_value())
    {
        return score::Unexpected{update_param_set_result.error()};
    }

    auto check_parameter_set_updates_result = config_provider_->CheckParameterSetUpdates();
    if (!check_parameter_set_updates_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__ << "Couldn't check parameter set updates";
    }

    UpdateParameterSetCache(std::move(parameters.value()));

    return {};
}

score::Result<std::string> RequestHandler::HandleGetParameterGroupValues(
    const std::string& calibration_parameter_set_name) noexcept
{
    const auto parameter_set_name_result = RemoveParameterSetSuffix(calibration_parameter_set_name);
    if (!parameter_set_name_result.has_value())
    {
        return score::Unexpected{parameter_set_name_result.error()};
    }
    const auto& parameter_set_name_without_suffix = parameter_set_name_result.value();

    auto parameter_set_result =
        config_provider_->GetParameterSet(parameter_set_name_without_suffix, kConfigProviderResponseTimeout);
    if (!parameter_set_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << "Couldn't get parameter_set:" << parameter_set_name_without_suffix;
        return score::Unexpected{parameter_set_result.error()};
    }
    auto parameter_set_result_formated = parameter_set_result.value()->FormatAsKeyValuePairs();
    if (!parameter_set_result_formated.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << "Couldn't get parameter_set: " << parameter_set_name_without_suffix
                                   << " as string.";
        return score::Unexpected{parameter_set_result_formated.error()};
    }
    return parameter_set_result_formated.value();
}

score::Result<std::string> RequestHandler::HandleGetParameterValue(const std::string& calibration_parameter_set_name,
                                                                   const std::string& parameter_name) noexcept
{
    const auto parameter_set_name_result = RemoveParameterSetSuffix(calibration_parameter_set_name);
    if (!parameter_set_name_result.has_value())
    {
        return score::Unexpected{parameter_set_name_result.error()};
    }
    const auto& parameter_set_name_without_suffix = parameter_set_name_result.value();

    auto parameter_set_result =
        config_provider_->GetParameterSet(parameter_set_name_without_suffix, kConfigProviderResponseTimeout);
    if (!parameter_set_result.has_value())
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << "Couldn't get parameter_set: " << parameter_set_name_without_suffix;
        return score::Unexpected{parameter_set_result.error()};
    }

    const auto parameter_set = parameter_set_result.value();
    const auto value_json = parameter_set->GetParameterAsJsonAny(parameter_name);
    if (!value_json.has_value())
    {
        return score::Unexpected{value_json.error()};
    }
    score::json::JsonWriter writer{};
    return writer.ToBuffer(value_json.value().get());
}

score::Result<std::string> RequestHandler::HandleGetDeclarations() noexcept
{
    const auto result = file_factory_->Open(kParametersDeclarationFilePath.data(), std::ios::in | std::ios::binary);
    if ((!result.has_value() || (result.value() == nullptr)) || !(*result.value()))
    {
        score::mw::log::LogError() << "RequestHandler::" << __func__
                                   << ": failed to load JSON file: " << kParametersDeclarationFilePath;
        return score::Unexpected{MakeError(CalibrationServerError::kDeclarationFileMalformed)};
    }
    std::stringstream buffer;
    buffer << result.value()->rdbuf();
    return buffer.str();
}

void RequestHandler::UpdateParameterSetCache(score::json::Object parameters)
{
    std::lock_guard<std::mutex> lock(updated_parameters_mutex_);
    new_updated_parameters_ = true;
    for (auto& [param_name, param_value] : parameters)
    {
        updated_parameters_[param_name] = std::move(param_value);
    }
}

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
