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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_LOG_UPDATED_PARAMETERS_HANDLER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_LOG_UPDATED_PARAMETERS_HANDLER_IMPL_H

#include "score/concurrency/interruptible_wait.h"
#include "score/json/json_writer.h"

#include <memory>
#include <mutex>

namespace score
{
namespace config_management
{
namespace calibration_server
{

class LogUpdatedParametersHandler
{
  public:
    LogUpdatedParametersHandler(const score::json::Object& updated_parameters,
                                bool& new_updated_parameters,
                                std::mutex& updated_parameters_mutex,
                                const std::chrono::milliseconds cyclic_logging_delay_ms,
                                std::shared_ptr<score::json::IJsonWriter> json_writer);
    ~LogUpdatedParametersHandler() = default;
    LogUpdatedParametersHandler(LogUpdatedParametersHandler&&) = default;

    void operator()(const score::cpp::stop_token stop_token);

  private:
    const score::json::Object& updated_parameters_;
    bool& new_updated_parameters_;
    std::mutex& updated_parameters_mutex_;
    std::chrono::milliseconds cyclic_logging_delay_ms_;
    std::shared_ptr<score::json::IJsonWriter> json_writer_;
    std::string all_updated_parameters_string_cached_;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REQUEST_HANDLER_DETAILS_LOG_UPDATED_PARAMETERS_HANDLER_IMPL_H
