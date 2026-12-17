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
#include "score/config_management/config_daemon/code/app/details/config_daemon_impl.h"
#include "score/concurrency/interruptible_wait.h"
#include "score/config_management/config_daemon/code/services/internal_config_provider_service.h"
#include "score/filesystem/error.h"
#include "score/json/json_parser.h"
#include "score/os/stat.h"
#include "score/scope_exit/scope_exit.h"

#include <score/utility.hpp>

namespace score
{
namespace config_management
{
namespace config_daemon
{

using ::score::config_management::config_daemon::Factory;
using ::score::config_management::config_daemon::IInternalConfigProviderService;

namespace
{
constexpr const std::int32_t kExitCodeSuccess{0};
constexpr const std::int32_t kExitCodeFailure{1};

}  // namespace

ConfigDaemon::ConfigDaemon(std::unique_ptr<Factory> factory) noexcept
    : IConfigDaemon{},
      logger_{score::mw::log::CreateLogger(std::string_view{"App"})},
      factory_{std::move(factory)},
      parameterset_collection_manager_{nullptr},
      fault_event_reporter_{nullptr},
      plugins_{}
{
    logger_.LogDebug() << "ConfigDaemon::" << __func__;
    // 0x7F(hexadecimal) is equivalent to 0177(octal) in UNix permissions
    const auto result = score::os::Stat::instance().umask(score::os::IntegerToMode(0x7FU));
    if (not result.has_value())
    {
        logger_.LogError() << "ConfigDaemon::" << __func__
                           << "Failed to set umask for ConfigDaemon process: " << result.error().ToString();
    }
}

std::int32_t ConfigDaemon::Initialize(const ApplicationContext& context)
{
    score::cpp::ignore = context;
    logger_.LogInfo() << "ConfigDaemon::" << __func__;

    fault_event_reporter_ = factory_->CreateFaultEventReporter();
    if (fault_event_reporter_ == nullptr)
    {
        logger_.LogError() << "ConfigDaemon::" << __func__ << " FaultEventReporter creation failed";
        return kExitCodeFailure;
    }

    const auto prepare_plugins_result = PreparePlugins();
    if (prepare_plugins_result == kExitCodeFailure)
    {
        return prepare_plugins_result;
    }

    parameterset_collection_manager_ = factory_->CreateParameterSetCollectionManager(plugins_);
    if (parameterset_collection_manager_ == nullptr)
    {
        logger_.LogError() << "ConfigDaemon::" << __func__ << " ParameterSetCollectionManager creation failed";
        return kExitCodeFailure;
    }

    for (const auto& plugin : plugins_)
    {
        if (plugin == nullptr)
        {
            logger_.LogError() << "ConfigDaemon::" << __func__ << "Plugin is nullptr";
            return kExitCodeFailure;
        }

        const auto init_plugin_result = plugin->Initialize();
        if (init_plugin_result.has_value() == false)
        {
            logger_.LogWarn() << "ConfigDaemon::" << __func__
                              << "Plugin.Initialize() failed:" << init_plugin_result.error();
            return kExitCodeFailure;
        }
    }

    return kExitCodeSuccess;
}

std::int32_t ConfigDaemon::Run(const score::cpp::stop_token& token)
{
    logger_.LogInfo() << "ConfigDaemon::" << __func__;

    const auto load_result = parameterset_collection_manager_->LoadParameterSetCollectionFromStorage();
    if (!load_result.has_value())
    {
        logger_.LogError() << "ConfigDaemon::" << __func__ << ": Failed to load ParameterSetCollection from storage";
    }

    score::utils::ScopeExit<> deinitialize_plugin_instance([this, &logger = logger_]() noexcept {
        logger.LogInfo() << "ConfigDaemon::" << __func__ << "Exiting plugin execution scope";

        for (const auto& plugin : plugins_)
        {
            // LCOV_EXCL_START Can't be covered by unit tests. It has already been checked for nullptr
            // earlier in the Initialize method, and there is no way to set it to nullptr in the test.
            if (plugin != nullptr)
            {
                plugin->Deinitialize();
            }
            // LCOV_EXCL_STOP
        }
    });

    provided_services_container_ =
        factory_->CreateInternalConfigProviderService(parameterset_collection_manager_->GetParameterSetCollection());
    if (provided_services_container_.Size() == 0U)
    {
        logger_.LogError() << "ConfigDaemon::" << __func__
                           << "ProviderServicesContainer doesn't contain any InternalConfigProviderService";
        return kExitCodeFailure;
    }

    logger_.LogInfo() << "ConfigDaemon::" << __func__ << "InternalConfigProviderService offered.";
    if (load_result.has_value())
    {
        initial_qualifier_container_.SetInitialQualifierState(load_result.value());
    }

    for (const auto& plugin : plugins_)
    {
        // LCOV_EXCL_START Can't be covered by unit tests. It has already been checked for nullptr
        // earlier in the Initialize method, and there is no way to set it to nullptr in the test.
        if (plugin == nullptr)
        {
            logger_.LogError() << "ConfigDaemon::" << __func__ << "Plugin is nullptr";
            return kExitCodeFailure;
        }
        // LCOV_EXCL_STOP

        auto last_updated_parameter_set_sender =
            factory_->CreateLastUpdatedParameterSetSender(provided_services_container_);

        if (last_updated_parameter_set_sender.empty())
        {
            logger_.LogError() << "ConfigDaemon::" << __func__
                               << "Failed to create LastUpdatedPramaterSetSender callback";
            return kExitCodeFailure;
        }

        const auto plugin_run_result = plugin->Run(parameterset_collection_manager_,
                                                   std::move(last_updated_parameter_set_sender),
                                                   initial_qualifier_container_,
                                                   token,
                                                   fault_event_reporter_);
        if (plugin_run_result == kExitCodeFailure)
        {
            logger_.LogError() << "ConfigDaemon::" << __func__ << "Plugin.Run() failed";
            return kExitCodeFailure;
        }
    }

    auto* const internal_config_provider_service = provided_services_container_.Get<IInternalConfigProviderService>();
    if (internal_config_provider_service == nullptr)
    {
        logger_.LogError() << "ConfigDaemon::" << __func__ << "InternalConfigProviderService is not available";
        return kExitCodeFailure;
    }
    internal_config_provider_service->SetInitialQualifierState(initial_qualifier_container_.GetInitialQualifierState());

    score::concurrency::wait_until_stop_requested(token);

    logger_.LogInfo() << "ConfigDaemon::" << __func__ << "Stop requested";
    provided_services_container_.StopAll();

    return kExitCodeSuccess;
}

std::int32_t ConfigDaemon::PreparePlugins()
{
    auto plugin_collector = factory_->CreatePluginCollector();
    if (plugin_collector == nullptr)
    {
        logger_.LogError() << "ConfigDaemon::" << __func__ << "factory could not create PluginCollector";
        return kExitCodeFailure;
    }

    plugins_ = plugin_collector->CreatePlugins();
    logger_.LogDebug() << "ConfigDaemon::" << __func__ << "Created " << plugins_.size() << " plugins.";

    return kExitCodeSuccess;
}

}  // namespace config_daemon
}  // namespace config_management
}  // namespace score
