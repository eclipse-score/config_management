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

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/details/runtime_calibration_plugin_impl.h"

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/error/error.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

using ::score::config_management::config_daemon::InitialQualifierContainer;
using ::score::config_management::config_daemon::IPlugin;
using ::score::config_management::config_daemon::LastUpdatedParameterSetSender;
using ::score::config_management::config_daemon::data_model::IParameterSetCollection;
using ::score::config_management::config_daemon::data_model::IParameterSetCollectionManager;
using ::score::config_management::config_daemon::fault_event_reporter::IFaultEventReporter;

RuntimeCalibrationPluginImpl::RuntimeCalibrationPluginImpl(std::unique_ptr<Factory> factory) noexcept
    : IPlugin{}, factory_{std::move(factory)}, logger_{score::mw::log::CreateLogger(std::string_view{"CalR"})}
{
    logger_.LogInfo() << "RuntimeCalibrationPlugin::" << __func__ << " - Created";
}

score::Result<void> RuntimeCalibrationPluginImpl::Initialize()
{
    if (factory_ == nullptr)
    {
        logger_.LogError() << "RuntimeCalibrationPlugin::" << __func__ << " - factory_ is null ptr";
        return score::Unexpected{MakeError(CalibrationError::kNullPtrFactoryError, "factory_ is null ptr")};
    }

    return {};
}

void RuntimeCalibrationPluginImpl::Deinitialize() noexcept {}

std::int32_t RuntimeCalibrationPluginImpl::Run(
    std::shared_ptr<IParameterSetCollectionManager> parameterset_collection_manager,
    LastUpdatedParameterSetSender cbk_send_last_updated_parameter_set,
    [[maybe_unused]] InitialQualifierContainer& initial_qualifier_container,
    score::cpp::stop_token stop_token,
    [[maybe_unused]] std::shared_ptr<IFaultEventReporter> fault_event_reporter)
{
    if ((factory_ == nullptr) || (parameterset_collection_manager == nullptr))
    {
        logger_.LogError() << "RuntimeCalibrationPlugin::" << __func__ << " - Invalid runtime dependencies";
        return EXIT_FAILURE;
    }

    parameterset_collection_ = parameterset_collection_manager->GetParameterSetCollection();

    auto calibration_update_observer = factory_->CreateCalibrationUpdateObserver();
    if (calibration_update_observer == nullptr)
    {
        logger_.LogError() << "RuntimeCalibrationPlugin::" << __func__
                           << " - Failed to create calibration update observer";
        return EXIT_FAILURE;
    }

    // The service is created and offered only once calibration gets enabled.
    const auto last_updated_parameter_set_sender =
        std::make_shared<LastUpdatedParameterSetSender>(std::move(cbk_send_last_updated_parameter_set));
    const auto create_calibration_service = [factory = factory_.get(),
                                             parameter_data = parameterset_collection_,
                                             last_updated_parameter_set_sender,
                                             calibration_update_observer]() {
        return factory->CreateCalibrationService(
            parameter_data,
            [last_updated_parameter_set_sender](const std::string_view parameter_set_name) noexcept -> bool {
                return (*last_updated_parameter_set_sender)(parameter_set_name);
            },
            calibration_update_observer);
    };
    auto calibration_service_toggler = factory_->CreateServiceToggler(create_calibration_service);
    if (calibration_service_toggler == nullptr)
    {
        logger_.LogError() << "RuntimeCalibrationPlugin::" << __func__ << " - Failed to create service toggler";
        return EXIT_FAILURE;
    }

    calibration_enabler_ = factory_->CreateCalibrationEnabler(stop_token);
    if (calibration_enabler_ == nullptr)
    {
        logger_.LogError() << "RuntimeCalibrationPlugin::" << __func__ << " - Failed to create calibration enabler";
        return EXIT_FAILURE;
    }

    calibration_enabler_->SetCalibrationEnabledCallback(
        [calibration_service_toggler = std::move(calibration_service_toggler)](bool enabled) noexcept {
            if (calibration_service_toggler != nullptr)
            {
                calibration_service_toggler->ToggleInterface(enabled);
            }
        });

    return EXIT_SUCCESS;
}

score::Result<void> RuntimeCalibrationPluginImpl::ParameterSetCollectionUpdateStart(
    [[maybe_unused]] IParameterSetCollection& parameter_set_collection)
{
    // Does not process parameter-set updates.
    // That responsibility belongs to calibration_loader plugin.
    return {};
}

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
