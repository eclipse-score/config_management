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
#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_PROXIES_DETAILS_INTERNAL_CONFIG_PROVIDER_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_PROXIES_DETAILS_INTERNAL_CONFIG_PROVIDER_IMPL_H

#include "score/config_management/config_provider/code/proxies/details/internal_config_provider_proxy.h"
#include "score/config_management/config_provider/code/proxies/internal_config_provider.h"
#include "score/config_management/lib/mw_com_types/internal_config_provider_type.h"

#include "score/concurrency/condition_variable.h"
#include "score/config_management/config_provider/code/config_provider/factory/buffer_size_report.h"
#include "score/json/i_json_parser.h"
#include "score/mw/log/logger.h"

#include <score/jthread.hpp>
#include <score/optional.hpp>
#include <score/unordered_set.hpp>

#include <atomic>
#include <chrono>
#include <mutex>
#include <string_view>

namespace score
{
namespace config_management
{
namespace config_provider
{

class InternalConfigProvider final : public IInternalConfigProvider
{
  public:
    using InternalMwComProxy = InternalConfigProviderProxy;
    using IInternalConfigProvider::GetParameterSet;

    explicit InternalConfigProvider(std::unique_ptr<InternalMwComProxy> proxy);

    InternalConfigProvider(const InternalConfigProvider&) = delete;
    InternalConfigProvider(InternalConfigProvider&&) = delete;
    InternalConfigProvider& operator=(const InternalConfigProvider&) & = delete;
    InternalConfigProvider& operator=(InternalConfigProvider&&) = delete;
    ~InternalConfigProvider() noexcept override;

    score::Result<score::json::Any> GetParameterSet(
        const std::string_view set_name,
        const std::chrono::milliseconds timeout,
        const score::config_management::config_provider::AdditionalShmSizing& sizing) const override;
    bool TrySubscribeToLastUpdatedParameterSetEvent(const score::cpp::stop_token& stop_token,
                                                    OnChangedParameterSetCallback&& callback) override;

    InitialQualifierState GetInitialQualifierState(const std::chrono::milliseconds timeout) const override;

    /// @brief Registers a callback for InitialQualifierState updates.
    /// @details This does not establish a subscription; notifications are set up by the backend. If the cached state
    /// is not kUndefined, it is delivered immediately. Only one callback can be registered; subsequent attempts
    /// return an error.  Any invocation of this callback always happens without holding the state mutex.
    /// @return kEmptyCallbackProvided if the callback is empty; kCallbackAlreadySet if already registered.
    score::Result<void> RegisterOnChangedInitialQualifierState(
        InitialQualifierStateNotifierCallbackType callback) override;

    void StartParameterSetUpdatePollingRoutine(
        score::cpp::optional<std::size_t> max_samples_limit,
        score::cpp::optional<std::chrono::milliseconds> polling_cycle_interval) override;
    void StopParameterSetUpdatePollingRoutine() noexcept override;

    void CheckParameterSetUpdates() noexcept override;

  private:
    /// @brief This method get from proxy last updated samples of parameter sets.
    /// @details Assumption of use.
    /// last_updated_parameter_set_names_mutex_ should be locked before call.
    bool GetLastUpdatedParameterSetNewSamples();

    /// @brief Receive handler registered with the proxy field, invoked by the mw::com runtime on its own
    /// thread whenever a new initial_qualifier_state sample arrives. Drains the sample and, if a callback is
    /// registered, forwards the converted value to it.
    void InitialQualifierStateReceiveHandler();

    /// @brief Notifies the registered callback about a change in the initial qualifier state.
    /// @details This method acquires the necessary locks to ensure that the callback is invoked in a thread-safe manner
    /// and only when the state has actually changed.
    void NotifyInitialQualifierStateChange();

    score::mw::log::Logger& logger_;
    std::unique_ptr<InternalMwComProxy> proxy_;
    OnChangedParameterSetCallback on_changed_parameter_set_callback_;
    AvailabilityNotificationCallback is_available_notification_callback_;

    std::atomic<bool> initial_qualifier_state_callback_registered_{false};
    mutable std::mutex initial_qualifier_state_callback_invocation_mutex_;
    InitialQualifierStateNotifierCallbackType on_changed_initial_qualifier_state_callback_;
    InitialQualifierState last_notified_initial_qualifier_state_{InitialQualifierState::kUndefined};

    mutable std::mutex initial_qualifier_state_mutex_;
    score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState initial_qualifier_state_{
        score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kUndefined};

    std::size_t max_samples_limit_;
    std::chrono::milliseconds polling_cycle_interval_;
    score::concurrency::InterruptibleConditionalVariable polling_routine_cv_;
    score::cpp::pmr::unordered_set<std::string> last_updated_parameter_set_names_;
    mutable std::mutex mutex_;
    // We intentionally put the jthread as last member since this ensures that upon destruction of our class
    // we first wait for the jthread to finish prior to destroying any other member which it might still access.
    score::cpp::optional<score::cpp::jthread> polling_thread_;
};

}  // namespace config_provider
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_PROXIES_DETAILS_INTERNAL_CONFIG_PROVIDER_IMPL_H
