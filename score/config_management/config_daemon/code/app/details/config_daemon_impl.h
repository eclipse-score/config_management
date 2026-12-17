// *******************************************************************************
// Copyright (c) 2025 Contributors to the Eclipse Foundation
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
#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_APP_DETAILS_CONFIG_DAEMON_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_APP_DETAILS_CONFIG_DAEMON_IMPL_H

#include "score/config_management/config_daemon/code/app/config_daemon.h"
#include "score/config_management/config_daemon/code/data_model/parameterset_collection_manager.h"
#include "score/config_management/config_daemon/code/factory/factory.h"
#include "score/config_management/config_daemon/code/fault_event_reporter/fault_event_reporter.h"
#include "score/config_management/config_daemon/code/initial_qualifier_container/details/initial_qualifier_container_impl.h"
#include "score/config_management/config_daemon/code/plugins/plugin.h"

#include "score/mw/log/logger.h"
#include "score/mw/service/provided_services_container.h"
#include "score/result/result.h"

#include <memory>
#include <vector>

namespace score
{
namespace config_management
{
namespace config_daemon
{

using ::score::config_management::config_daemon::InitialQualifierContainerImpl;

class ConfigDaemon final : public IConfigDaemon
{
  public:
    using ApplicationContext = score::mw::lifecycle::ApplicationContext;

    explicit ConfigDaemon(std::unique_ptr<::score::config_management::config_daemon::Factory> factory) noexcept;
    ConfigDaemon(const ConfigDaemon&) = delete;
    ConfigDaemon(ConfigDaemon&&) = delete;
    ConfigDaemon& operator=(const ConfigDaemon&) = delete;
    ConfigDaemon& operator=(ConfigDaemon&&) = delete;
    ~ConfigDaemon() override = default;

    std::int32_t Initialize(const ApplicationContext& context) override;
    std::int32_t Run(const score::cpp::stop_token& token) override;

  private:
    std::int32_t PreparePlugins();

    score::mw::log::Logger& logger_;
    std::unique_ptr<::score::config_management::config_daemon::Factory> factory_;
    std::shared_ptr<::score::config_management::config_daemon::data_model::IParameterSetCollectionManager>
        parameterset_collection_manager_;
    std::shared_ptr<::score::config_management::config_daemon::fault_event_reporter::IFaultEventReporter>
        fault_event_reporter_;
    ::score::mw::service::ProvidedServicesContainer provided_services_container_;
    InitialQualifierContainerImpl initial_qualifier_container_;
    std::vector<std::shared_ptr<::score::config_management::config_daemon::IPlugin>> plugins_;
};

}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_APP_DETAILS_CONFIG_DAEMON_IMPL_H
