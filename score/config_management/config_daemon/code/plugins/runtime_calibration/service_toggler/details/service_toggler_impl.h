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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICE_TOGGLER_DETAILS_SERVICE_TOGGLER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICE_TOGGLER_DETAILS_SERVICE_TOGGLER_IMPL_H

#include "score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/service_toggler.h"
#include "score/mw/service/provided_services_container.h"

#include "score/config_management/config_daemon/code/data_model/parameterset_collection.h"
#include "score/config_management/config_daemon/code/services/internal_config_provider_service.h"

#include <memory>

/* KW_SUPPRESS_START:AUTOSAR.STYLE.SINGLE_STMT_PER_LINE: false positive */
namespace score
/* KW_SUPPRESS_END:AUTOSAR.STYLE.SINGLE_STMT_PER_LINE */
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

class ServiceTogglerImpl final : public ServiceToggler
{
  public:
    explicit ServiceTogglerImpl(ConfigCalibrationServiceCreator calibration_service_creator) noexcept;
    ~ServiceTogglerImpl() noexcept override;

    ServiceTogglerImpl(ServiceTogglerImpl&&) noexcept = delete;
    ServiceTogglerImpl(const ServiceTogglerImpl&) noexcept = delete;

    ServiceTogglerImpl& operator=(ServiceTogglerImpl&&) noexcept = delete;
    ServiceTogglerImpl& operator=(const ServiceTogglerImpl&) noexcept = delete;

    void ToggleInterface(const bool calibration_enabled) noexcept override;

  private:
    bool calibration_enabled_previous_;
    ConfigCalibrationServiceCreator calibration_service_creator_;
    std::unique_ptr<score::mw::service::ManagedService> calibration_service_;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICE_TOGGLER_DETAILS_SERVICE_TOGGLER_IMPL_H
