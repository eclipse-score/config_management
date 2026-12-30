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

#include "score/config_management/calibration_server/code/app/calibration_server.h"

#include "score/concurrency/interruptible_wait.h"
#include "score/mw/log/logging.h"

namespace score
{
namespace config_management
{
namespace calibration_server
{
namespace
{
constexpr std::int32_t kExitCodeSuccess{0};
constexpr std::int32_t kExitCodeFailure{1};
constexpr std::uint16_t kServerPort{8080};
constexpr std::chrono::milliseconds kConfigProviderWaitTimeout{10000U};
constexpr std::string_view kParameterSetSuffixArgument{"--parameter-set-suffix"};
}  // namespace

CalibrationServer::CalibrationServer(std::unique_ptr<IFactory> factory)
    : Application{},
      logger_{score::mw::log::CreateLogger(std::string_view{"App"})},
      factory_{std::move(factory)},
      rest_controller_{nullptr},
      config_calibration_{nullptr},
      parameter_set_suffix_{}
{
}

std::int32_t CalibrationServer::Initialize(const mw::lifecycle::ApplicationContext& context)
{
    // Empty means the deployment uses parameter set names verbatim.
    parameter_set_suffix_ = context.get_argument(kParameterSetSuffixArgument);
    logger_.LogInfo() << __func__ << "Initialize, parameter set suffix:" << parameter_set_suffix_;
    return kExitCodeSuccess;
}

std::int32_t CalibrationServer::Run(const score::cpp::stop_token& token)
{
    auto config_calibration_proxy = factory_->CreateConfigCalibrationProxy();
    if (!config_calibration_proxy.has_value())
    {
        logger_.LogError() << __func__ << " failed to create config calibration proxy needs: "
                           << config_calibration_proxy.error().UserMessage();
        return kExitCodeFailure;
    }
    auto container = config_calibration_proxy.value().WaitForMandatoryProxies(token);
    config_calibration_ = container.Extract<IConfigCalibrationProxy>();
    if (config_calibration_ == nullptr)
    {
        logger_.LogError() << __func__ << "failed to create config calibration proxy";
        return kExitCodeFailure;
    }

    auto config_provider = factory_->CreateConfigProvider(token);
    if (config_provider == nullptr)
    {
        logger_.LogError() << __func__ << "failed to create config provider";
        return kExitCodeFailure;
    }

    if (config_provider->WaitUntilConnected(kConfigProviderWaitTimeout, token) == false)
    {
        logger_.LogError() << __func__ << "connection attempt timed out";
        return kExitCodeFailure;
    }

    auto request_handler = factory_->CreateRequestHandler(
        std::move(config_calibration_), std::move(config_provider), parameter_set_suffix_);
    if (request_handler == nullptr)
    {
        logger_.LogError() << __func__ << "failed to create request handler object";
        return kExitCodeFailure;
    }

    rest_controller_ = factory_->CreateRestController(std::move(request_handler), kServerPort);
    if (rest_controller_ == nullptr)
    {
        logger_.LogError() << __func__ << "failed to create rest controller object";
        return kExitCodeFailure;
    }

    rest_controller_->Initialize();
    rest_controller_->Run();

    score::concurrency::wait_until_stop_requested(token);

    rest_controller_->Deinitialize();

    return kExitCodeSuccess;
}

}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
