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

#include "score/mw/log/logging.h"

namespace score
{
namespace config_management
{
namespace calibration_server
{

LogUpdatedParametersHandler::LogUpdatedParametersHandler(const score::json::Object& updated_parameters,
                                                         bool& new_updated_parameters,
                                                         std::mutex& updated_parameters_mutex,
                                                         const std::chrono::milliseconds cyclic_logging_delay_ms,
                                                         std::shared_ptr<score::json::IJsonWriter> json_writer)
    : updated_parameters_{updated_parameters},
      new_updated_parameters_{new_updated_parameters},
      updated_parameters_mutex_{updated_parameters_mutex},
      cyclic_logging_delay_ms_{cyclic_logging_delay_ms},
      json_writer_{std::move(json_writer)},
      all_updated_parameters_string_cached_{"{}"}
{
}

void LogUpdatedParametersHandler::operator()(const score::cpp::stop_token stop_token)
{
    while (!stop_token.stop_requested())
    {
        {
            std::lock_guard<std::mutex> lock(updated_parameters_mutex_);
            if (new_updated_parameters_)
            {
                auto all_updated_parameters_string_result = json_writer_->ToBuffer(updated_parameters_);
                if (all_updated_parameters_string_result.has_value())
                {
                    all_updated_parameters_string_cached_ = std::move(all_updated_parameters_string_result.value());
                }
                else
                {
                    score::mw::log::LogError()
                        << "LogUpdatedParametersHandler::" << __func__ << "Couldn't convert json to string with error:"
                        << all_updated_parameters_string_result.error().Message();
                }
                new_updated_parameters_ = false;
            }
        }

        score::mw::log::LogInfo() << "Updated parameters:" << all_updated_parameters_string_cached_;
        // Wait up to 10 seconds or stop signal received
        score::concurrency::wait_for(stop_token, cyclic_logging_delay_ms_);
    }
}

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
