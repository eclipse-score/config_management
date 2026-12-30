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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_DETAILS_REST_CONTROLLER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_DETAILS_REST_CONTROLLER_IMPL_H

#include "score/config_management/calibration_server/code/request_handler/i_request_handler.h"
#include "score/config_management/calibration_server/code/rest_controller/i_rest_controller.h"

#include <score/jthread.hpp>

#include <memory>
#include <mutex>

namespace crow  // forward declarations for crow types
{
template <typename... Middlewares>
class Crow;

using SimpleApp = Crow<>;
}  // namespace crow

namespace score
{
namespace config_management
{
namespace calibration_server
{

class RestController final : public IRestController
{
  public:
    RestController(std::unique_ptr<IRequestHandler> request_handler, std::uint16_t server_port);
    RestController(std::unique_ptr<IRequestHandler> request_handler,
                   std::uint16_t server_port,
                   std::unique_ptr<crow::SimpleApp> crow_app);
    ~RestController() override;

    RestController(RestController&&) = delete;
    RestController(const RestController&) = delete;
    RestController& operator=(RestController&&) & = delete;
    RestController& operator=(const RestController&) & = delete;

    void Initialize() noexcept override;
    void Run() override;
    void Deinitialize() noexcept override;

  private:
    std::unique_ptr<IRequestHandler> request_handler_;
    score::cpp::jthread crow_server_thread_{};
    std::mutex crow_app_mutex_;  // Mutex to protect crow_app_
    std::uint16_t server_port_;
    std::unique_ptr<crow::SimpleApp> crow_app_;
};

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_REST_CONTROLLER_DETAILS_REST_CONTROLLER_IMPL_H
