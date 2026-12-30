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
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/services/error/update_parameter_set_error_domain.h"

#include <crow.h>

#include "score/config_management/config_provider/code/config_provider/error/error.h"
#include "score/mw/log/logging.h"

#include <string>

namespace score
{
namespace config_management
{
namespace calibration_server
{
namespace
{
using score::config_management::config_provider::ConfigProviderError;

constexpr int kResponseCodeBadRequest{400};
constexpr int kResponseCodeNotFound{404};
constexpr int kResponseCodeInternalServerError{500};
constexpr int kResponseCodeOk{200};
}  // namespace

RestController::RestController(std::unique_ptr<IRequestHandler> request_handler, std::uint16_t server_port)
    : RestController(std::move(request_handler), server_port, std::make_unique<crow::SimpleApp>())
{
}

RestController::RestController(std::unique_ptr<IRequestHandler> request_handler,
                               std::uint16_t server_port,
                               std::unique_ptr<crow::SimpleApp> crow_app)
    : IRestController{},
      request_handler_(std::move(request_handler)),
      crow_server_thread_{},
      crow_app_mutex_{},
      server_port_{server_port},
      crow_app_{std::move(crow_app)}
{
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD(request_handler_ != nullptr);
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD(crow_app_ != nullptr);
}

RestController::~RestController() = default;

void RestController::Initialize() noexcept
{
    score::mw::log::LogInfo() << "RestController::" << __func__;

    // Lock the mutex before modifying crow_app_
    std::lock_guard<std::mutex> lock(crow_app_mutex_);

    // GET /parameter_groups/declarations endpoint
    CROW_ROUTE((*crow_app_), "/v1/parameter_groups/declarations")
    ([this]() {
        auto params_declarations_result = request_handler_->HandleGetDeclarations();
        if (params_declarations_result.has_value())
        {
            return crow::response(kResponseCodeOk, params_declarations_result.value());
        }
        score::mw::log::LogError() << "RestController::" << __func__
                                   << " Couldn't get parameters declarations with error:"
                                   << params_declarations_result.error().Message();
        return crow::response(kResponseCodeInternalServerError,
                              std::string{params_declarations_result.error().Message()});
    });

    // GET /parameter_groups/{group}/values endpoint
    CROW_ROUTE((*crow_app_), "/v1/parameter_groups/<string>/values")
    ([this](const std::string& calibration_parameter_set_name) {
        auto parameter_group_result = request_handler_->HandleGetParameterGroupValues(calibration_parameter_set_name);
        if (!parameter_group_result.has_value())
        {
            if (parameter_group_result.error() == ConfigProviderError::kParameterSetNotFound)
            {
                return crow::response(kResponseCodeNotFound, std::string{parameter_group_result.error().Message()});
            }
            return crow::response(kResponseCodeInternalServerError,
                                  std::string{parameter_group_result.error().Message()});
        }
        return crow::response(kResponseCodeOk, std::string{parameter_group_result.value()});
    });

    // PUT /parameter_groups/{group}/values endpoint
    CROW_ROUTE((*crow_app_), "/v1/parameter_groups/<string>/values")
        .methods(
            crow::HTTPMethod::PUT)([this](const crow::request& req, const std::string& calibration_parameter_set_name) {
            auto json_data = crow::json::load(req.body);
            if (!json_data)
            {
                return crow::response(kResponseCodeBadRequest, "Invalid JSON");
            }

            auto handle_put_result =
                request_handler_->HandlePutParameterGroupsValues(calibration_parameter_set_name, req.body);
            if (!handle_put_result.has_value())
            {
                score::mw::log::LogError() << "RestController::" << __func__
                                           << " Couldn't update values for group: " << calibration_parameter_set_name;
                if (handle_put_result.error() ==
                        config_daemon::runtime_calibration::UpdateParameterSetError::kParameterSetNotFound ||
                    handle_put_result.error() ==
                        config_daemon::runtime_calibration::UpdateParameterSetError::kParametersNotFound)
                {
                    return crow::response(kResponseCodeNotFound, std::string{handle_put_result.error().Message()});
                }
                return crow::response(kResponseCodeInternalServerError,
                                      std::string{handle_put_result.error().Message()});
            }
            return crow::response(kResponseCodeOk, "Values updated");
        });

    // GET /parameter_groups/{group}/parameters/{parameter_name}/value
    CROW_ROUTE((*crow_app_), "/v1/parameter_groups/<string>/parameters/<string>/value")
    ([this](const std::string& calibration_parameter_set_name, const std::string& parameter_name) {
        auto parameter_group_result =
            request_handler_->HandleGetParameterValue(calibration_parameter_set_name, parameter_name);
        if (!parameter_group_result.has_value())
        {
            if (parameter_group_result.error() == ConfigProviderError::kParameterSetNotFound ||
                parameter_group_result.error() == ConfigProviderError::kParameterNotFound)
            {
                return crow::response(kResponseCodeNotFound, std::string{parameter_group_result.error().Message()});
            }
            return crow::response(kResponseCodeInternalServerError,
                                  std::string{parameter_group_result.error().Message()});
        }

        return crow::response(kResponseCodeOk, parameter_group_result.value());
    });

    // PUT /parameter_groups/{group}/parameters/{parameter_name}/value
    CROW_ROUTE((*crow_app_), "/v1/parameter_groups/<string>/parameters/<string>/value")
        .methods(crow::HTTPMethod::PUT)([this](const crow::request& req,
                                               const std::string& calibration_parameter_set_name,
                                               const std::string& parameter_name) {
            auto handle_put_result =
                request_handler_->HandlePutParameterValue(calibration_parameter_set_name, parameter_name, req.body);
            if (!handle_put_result.has_value())
            {
                score::mw::log::LogError()
                    << "RestController::" << __func__ << " Couldn't update value for parameter: " << parameter_name
                    << " in group: " << calibration_parameter_set_name;
                if (handle_put_result.error() ==
                        config_daemon::runtime_calibration::UpdateParameterSetError::kParameterSetNotFound ||
                    handle_put_result.error() ==
                        config_daemon::runtime_calibration::UpdateParameterSetError::kParametersNotFound)
                {
                    return crow::response(kResponseCodeNotFound, std::string{handle_put_result.error().Message()});
                }
                return crow::response(kResponseCodeBadRequest, std::string{handle_put_result.error().Message()});
            }
            return crow::response(kResponseCodeOk, "Value updated");
        });
}

// LCOV_EXCL_START (Reaching this in unit test will cause a flakiness test.)
// and running servers in a unit test is not a good practice
// and this code is already covered by sctf
void RestController::Run()
{
    // Start Crow server in a separate thread
    crow_server_thread_ = score::cpp::jthread{[this]() {
        this->crow_app_->bindaddr("0.0.0.0").port(server_port_).run();  // This blocks until app.stop() is called
    }};
}

void RestController::Deinitialize() noexcept
{
    // Lock the mutex before modifying crow_app_
    std::lock_guard<std::mutex> lock(crow_app_mutex_);

    crow_app_->stop();
    // Ensure the Crow server thread is joined before exiting
    if (crow_server_thread_.joinable())
    {
        crow_server_thread_.join();
    }
}
// LCOV_EXCL_STOP

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
