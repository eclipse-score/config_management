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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_REQUEST_HANDLER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_REQUEST_HANDLER_IMPL_H

#include "score/config_management/calibration_server/code/proxies/i_config_calibration_proxy.h"
#include "score/config_management/calibration_server/code/request_handler/details/input_validator_impl.h"
#include "score/config_management/calibration_server/code/request_handler/i_request_handler.h"
#include "score/config_management/config_provider/code/config_provider/config_provider.h"
#include "score/config_management/lib/parameter_set_json_serializer/parameter_set_json_serializer.h"

#include "score/filesystem/filestream/file_factory.h"
#include "score/filesystem/filestream/i_file_factory.h"
#include "score/json/json_parser.h"
#include "score/json/json_writer.h"

#include <score/jthread.hpp>
#include <score/memory.hpp>

#include <mutex>
#include <string>

namespace score
{
namespace config_management
{
namespace calibration_server
{

inline constexpr std::chrono::milliseconds kCyclicLoggingDelay = std::chrono::milliseconds(10000);

class RequestHandler final : public IRequestHandler
{
  public:
    RequestHandler(std::unique_ptr<IConfigCalibrationProxy> config_calibration,
                   score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider,
                   std::string parameter_set_suffix,
                   std::unique_ptr<config_management::ParameterSetJsonSerializer> json_serializer,
                   std::unique_ptr<score::filesystem::IFileFactory> file_factory =
                       std::make_unique<score::filesystem::FileFactory>(),
                   std::shared_ptr<score::json::IJsonParser> json_parser = std::make_shared<score::json::JsonParser>(),
                   std::shared_ptr<score::json::IJsonWriter> json_writer = std::make_shared<score::json::JsonWriter>(),
                   const std::chrono::milliseconds cyclic_logging_delay_ms = kCyclicLoggingDelay);
    ~RequestHandler();
    RequestHandler(RequestHandler&&) = delete;
    RequestHandler(const RequestHandler&) = delete;

    RequestHandler& operator=(RequestHandler&&) & = delete;
    RequestHandler& operator=(const RequestHandler&) & = delete;

    score::Result<void> HandlePutParameterValue(const std::string& calibration_parameter_set_name,
                                                const std::string& parameter_name,
                                                const std::string& value) noexcept override;
    score::Result<std::string> HandleGetParameterGroupValues(
        const std::string& calibration_parameter_set_name) noexcept override;
    score::Result<void> HandlePutParameterGroupsValues(const std::string& calibration_parameter_set_name,
                                                       const std::string& value) noexcept override;
    score::Result<std::string> HandleGetParameterValue(const std::string& calibration_parameter_set_name,
                                                       const std::string& parameter_name) noexcept override;
    score::Result<std::string> HandleGetDeclarations() noexcept override;

  private:
    score::Result<score::json::Object> ParseParameterGroupValues(const std::string& value) const;
    score::Result<score::json::Object> ParseParameterValue(const std::string& parameter_name,
                                                           const std::string& value) const;
    score::Result<std::string> SerializeParameters(const score::json::Object& parameters) const;
    score::Result<std::string> RemoveParameterSetSuffix(const std::string& calibration_parameter_set_name) const;
    void UpdateParameterSetCache(score::json::Object parameters);

    std::unique_ptr<IConfigCalibrationProxy> config_calibration_;
    score::cpp::pmr::unique_ptr<config_provider::ConfigProvider> config_provider_;
    std::unique_ptr<score::filesystem::IFileFactory> file_factory_;
    InputValidator input_validator_;
    std::shared_ptr<score::json::IJsonParser> json_parser_;
    score::json::Object updated_parameters_;
    bool new_updated_parameters_;
    std::mutex updated_parameters_mutex_;
    std::string parameter_set_suffix_;
    std::unique_ptr<config_management::ParameterSetJsonSerializer> json_serializer_;
    // Must stay last: the worker thread starts in the constructor and reads the members above.
    score::cpp::jthread log_updated_parameters_worker_thread_;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_REQUEST_HANDLER_IMPL_H
