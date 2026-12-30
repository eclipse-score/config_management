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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_DETAILS_RUNTIME_CALIBRATION_PLUGIN_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_DETAILS_RUNTIME_CALIBRATION_PLUGIN_IMPL_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer/calibration_update_observer.h"
#include "score/config_management/config_daemon/code/plugins/runtime_calibration/factory/factory.h"

#include "score/config_management/config_daemon/code/plugins/plugin.h"
#include "score/mw/log/logger.h"

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class RuntimeCalibrationPluginImpl final : public ::score::config_management::config_daemon::IPlugin
{
  public:
    explicit RuntimeCalibrationPluginImpl(std::unique_ptr<Factory> factory) noexcept;

    RuntimeCalibrationPluginImpl(RuntimeCalibrationPluginImpl&&) = delete;
    RuntimeCalibrationPluginImpl(const RuntimeCalibrationPluginImpl&) = delete;
    RuntimeCalibrationPluginImpl& operator=(RuntimeCalibrationPluginImpl&&) = delete;
    RuntimeCalibrationPluginImpl& operator=(const RuntimeCalibrationPluginImpl&) = delete;

    score::Result<void> Initialize() override;
    void Deinitialize() noexcept override;

    std::int32_t Run(
        std::shared_ptr<::score::config_management::config_daemon::data_model::IParameterSetCollectionManager>
            parameterset_collection_manager,
        ::score::config_management::config_daemon::LastUpdatedParameterSetSender cbk_send_last_updated_parameter_set,
        ::score::config_management::config_daemon::InitialQualifierContainer& initial_qualifier_container,
        score::cpp::stop_token stop_token,
        std::shared_ptr<::score::config_management::config_daemon::fault_event_reporter::IFaultEventReporter>
            fault_event_reporter) override;

    score::Result<void> ParameterSetCollectionUpdateStart(
        ::score::config_management::config_daemon::data_model::IParameterSetCollection& parameter_set_collection)
        override;

    ~RuntimeCalibrationPluginImpl() noexcept override = default;

  private:
    std::shared_ptr<::score::config_management::config_daemon::data_model::IParameterSetCollection>
        parameterset_collection_;
    std::shared_ptr<Factory> factory_;
    std::unique_ptr<CalibrationEnabler> calibration_enabler_;
    score::mw::log::Logger& logger_;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_DETAILS_RUNTIME_CALIBRATION_PLUGIN_IMPL_H
