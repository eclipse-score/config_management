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
#include "score/config_management/config_provider/code/proxies/details/internal_config_provider_impl.h"
#include "score/config_management/config_provider/code/config_provider/error/error.h"

#include "score/concurrency/future/interruptible_promise.h"
#include "score/json/json_parser.h"

#include <sstream>

namespace score
{
namespace config_management
{
namespace config_provider
{

using score::config_management::config_provider::ConfigProviderError;

namespace
{
constexpr std::size_t kDefaultMaxSamplesLimit{500U};
constexpr std::chrono::seconds kDefaultPollingCycleInterval{5U};

InitialQualifierState Convert(const score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState value)
{
    // Suppress "AUTOSAR C++14 M6-4-5" and "AUTOSAR C++14 M6-4-3".
    // Rationale: The `return` statements in this case clause unconditionally exits the switch case, making an
    // additional `break` statement redundant.
    // coverity[autosar_cpp14_m6_4_3_violation] See above
    switch (value)
    {
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        case score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kDefault:
            return InitialQualifierState::kDefault;
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        case score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kInProgress:
            return InitialQualifierState::kInProgress;
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        case score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kQualified:
            return InitialQualifierState::kQualified;
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        case score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kQualifying:
            return InitialQualifierState::kQualifying;
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        case score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kUnqualified:
            return InitialQualifierState::kUnqualified;
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        case score::config_management::config_daemon::mw_com_icp_types::InitialQualifierState::kUndefined:
            return InitialQualifierState::kUndefined;
        // coverity[autosar_cpp14_m6_4_5_violation] Return will terminate this switch clause
        default:
            return InitialQualifierState::kUndefined;
    }
}
}  // namespace

InternalConfigProvider::InternalConfigProvider(std::unique_ptr<InternalMwComProxy> proxy)
    : IInternalConfigProvider{},
      logger_{score::mw::log::CreateLogger(std::string_view{"CfgP"})},
      proxy_{std::move(proxy)},
      is_available_notification_callback_{},
      max_samples_limit_{kDefaultMaxSamplesLimit},
      polling_cycle_interval_{kDefaultPollingCycleInterval}
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD(proxy_ != nullptr);
    // Register a push-based receive handler so InitialQualifierState updates are picked up as soon as the
    // mw::com runtime delivers them, without relying on the parameter-set polling thread.
    if (const auto set_receive_handler_result = proxy_->initial_qualifier_state.SetReceiveHandler([this]() {
            this->InitialQualifierStateReceiveHandler();
        });
        not set_receive_handler_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to register InitialQualifierState receive handler: "
                           << set_receive_handler_result.error().Message();
    }
    else if (const auto subscribe_result = proxy_->initial_qualifier_state.Subscribe(1);
             not subscribe_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to subscribe to InitialQualifierState updates: "
                           << subscribe_result.error().Message();
    }
    else
    {
        // Added a one-time InitialQualifierStateReceiveHandler() call after successful subscription to drain any
        // already-available sample which got received prior to our `Subscribe()` call above.
        InitialQualifierStateReceiveHandler();
    }
}

InternalConfigProvider::~InternalConfigProvider() noexcept
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;
    polling_thread_.reset();
    proxy_->last_updated_parameter_set.Unsubscribe();
    proxy_->initial_qualifier_state.Unsubscribe();
    if (const auto unset_receive_handler_result = proxy_->initial_qualifier_state.UnsetReceiveHandler();
        not unset_receive_handler_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to unregister InitialQualifierState receive handler: "
                           << unset_receive_handler_result.error().Message();
    }
}

score::Result<score::json::Any> InternalConfigProvider::GetParameterSet(
    const std::string_view set_name,
    const std::chrono::milliseconds timeout,
    const score::config_management::config_provider::AdditionalShmSizing& sizing) const
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__ << "[" << set_name << "]: timeout: " << timeout;

    // Compared against sizing.max_name_length (computed from buffer_size_report.json), not a fixed constant:
    // score::config_management::config_daemon::mw_com_icp_types::kMaxParameterSetNameSize only bounds the fixed-size
    // last_updated_parameter_set EVENT (calibration-only); coding parameter set names routinely exceed it.
    if (set_name.size() > sizing.max_name_length)
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__ << ": set_name too long (" << set_name.size()
                           << " > " << sizing.max_name_length << ")";
        return score::MakeUnexpected(ConfigProviderError::kParameterSetNameTooLong);
    }

    std::unique_lock<std::mutex> lock{mutex_};
    auto allocated_args = proxy_->get_parameter_set.Allocate();
    if (!allocated_args.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__ << ": Could not allocate method args";
        return score::MakeUnexpected(ConfigProviderError::kMethodArgumentAllocationFailed);
    }

    auto& [param_set_name_buffer, max_payload_size] = allocated_args.value();

    if (param_set_name_buffer->Capacity() == 0U)
    {
        param_set_name_buffer->ReserveOnce(sizing.max_name_length);
    }
    else
    {
        param_set_name_buffer->Clear();
    }
    for (const auto c : set_name)
    {
        param_set_name_buffer->emplace_back(static_cast<std::uint8_t>(c));
    }

    *max_payload_size = sizing.max_payload_size;

    auto get_result = proxy_->get_parameter_set(std::move(param_set_name_buffer), std::move(max_payload_size));
    lock.unlock();

    if (!get_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__ << ": get_parameter_set call failed";
        return score::MakeUnexpected(ConfigProviderError::kGetParameterSetCallFailed);
    }

    // No nullptr check needed here: get_result.value() is a MethodReturnTypePtr referencing the return-value
    // storage that was allocated for this call (via Allocate()/InitializeReturnValue()) before
    // proxy_->get_parameter_set() was invoked. Since get_result.has_value() is true at this point, the mw::com binding
    // guarantees this storage was successfully populated by the skeleton side, so dereferencing it is always safe on
    // the success path.
    const auto& result_array = *get_result.value();
    const std::string_view result{
        // Character access to the byte representation is permitted and avoids copying the shared-memory payload.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast) avoids copying the shared-memory payload
        reinterpret_cast<const char*>(result_array.Data()),
        result_array.size(),
    };

    if (result == score::config_management::config_daemon::mw_com_icp_types::kParameterSetNotFoundContent)
    {
        return score::MakeUnexpected(ConfigProviderError::kParameterSetNotFound);
    }

    if (result == score::config_management::config_daemon::mw_com_icp_types::kParameterSetPayloadTooLargeContent)
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__ << ": parameter set '" << set_name
                           << "' payload exceeds the allocated call_max_payload_size";
        return score::MakeUnexpected(ConfigProviderError::kParameterSetPayloadTooLarge);
    }

    const score::json::JsonParser json_parser{};
    return json_parser.FromBuffer(result);
}

bool InternalConfigProvider::TrySubscribeToLastUpdatedParameterSetEvent(const score::cpp::stop_token& stop_token,
                                                                        OnChangedParameterSetCallback&& callback)
{
    (void)stop_token;
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;
    std::unique_lock<std::mutex> lock{mutex_};
    if (const auto subscribe_result = proxy_->last_updated_parameter_set.Subscribe(2); not subscribe_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to subscribe to LastUpdatedParameterSet event: "
                           << subscribe_result.error().Message();
        return false;
    }
    on_changed_parameter_set_callback_ = std::move(callback);

    return true;
}

score::Result<void> InternalConfigProvider::RegisterOnChangedInitialQualifierState(
    InitialQualifierStateNotifierCallbackType callback)
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;

    if (callback.empty())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__ << ": InitialQualifierState callback is empty";
        return score::MakeUnexpected(ConfigProviderError::kEmptyCallbackProvided);
    }

    bool expected{false};
    if (not initial_qualifier_state_callback_registered_.compare_exchange_strong(expected, true))
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": InitialQualifierState callback is already registered";
        return score::MakeUnexpected(ConfigProviderError::kCallbackAlreadySet);
    }

    std::unique_lock<std::mutex> callback_lock{initial_qualifier_state_callback_invocation_mutex_};
    on_changed_initial_qualifier_state_callback_ = std::move(callback);
    last_notified_initial_qualifier_state_ = InitialQualifierState::kUndefined;
    callback_lock.unlock();

    NotifyInitialQualifierStateChange();
    return {};
}

void InternalConfigProvider::InitialQualifierStateReceiveHandler()
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;
    std::unique_lock<std::mutex> lock{initial_qualifier_state_mutex_};

    const auto available_samples = proxy_->initial_qualifier_state.GetNumNewSamplesAvailable();
    if (not available_samples.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to inspect pending InitialQualifierState samples: "
                           << available_samples.error().Message();
        return;
    }
    if (available_samples.value() == 0U)
    {
        return;
    }

    const auto drain_result = proxy_->initial_qualifier_state.GetNewSamples(
        [this](const auto& sample) noexcept {
            if (sample)
            {
                initial_qualifier_state_ = *sample;
            }
        },
        available_samples.value());
    if (not drain_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to retrieve InitialQualifierState samples: " << drain_result.error().Message();
        return;
    }

    lock.unlock();
    NotifyInitialQualifierStateChange();
}

void InternalConfigProvider::NotifyInitialQualifierStateChange()
{
    // We acquire an extra lock ONLY for the invocation of the callback to be sure to always invoke the callback in the
    // expected order and never concurrently.
    std::lock_guard callback_invocation_lock{initial_qualifier_state_callback_invocation_mutex_};
    const auto current_state = GetInitialQualifierState(std::chrono::milliseconds{0});
    if ((not on_changed_initial_qualifier_state_callback_.empty()) &&
        (current_state != last_notified_initial_qualifier_state_))
    {
        last_notified_initial_qualifier_state_ = current_state;
        on_changed_initial_qualifier_state_callback_(current_state);
    }
}

InitialQualifierState InternalConfigProvider::GetInitialQualifierState(const std::chrono::milliseconds timeout) const
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__ << "timeout: " << timeout;

    std::unique_lock<std::mutex> lock{initial_qualifier_state_mutex_};
    const auto value_converted = Convert(initial_qualifier_state_);
    lock.unlock();
    logger_.LogInfo() << "InternalConfigProvider::" << __func__
                      << ": InitialQualifierState: " << score::cpp::to_underlying(value_converted);
    return value_converted;
}

void InternalConfigProvider::StartParameterSetUpdatePollingRoutine(
    score::cpp::optional<std::size_t> max_samples_limit,
    score::cpp::optional<std::chrono::milliseconds> polling_cycle_interval)
{
    const std::lock_guard<std::mutex> lock{mutex_};
    if (polling_thread_.has_value() && polling_thread_->joinable())
    {
        logger_.LogWarn() << "InternalConfigProvider::" << __func__ << ": Routine already in progress";
        return;
    }

    max_samples_limit_ = max_samples_limit.value_or(kDefaultMaxSamplesLimit);
    polling_cycle_interval_ = polling_cycle_interval.value_or(kDefaultPollingCycleInterval);

    logger_.LogDebug() << "InternalConfigProvider::" << __func__ << "max_samples_limit: " << max_samples_limit_
                       << ", polling_cycle_interval: " << polling_cycle_interval_;
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD_MESSAGE(max_samples_limit_ > 0U,
                           "InternalConfigProvider::OnChangedParameterSet() max_samples_limit must not be zero");
    SCORE_LANGUAGE_FUTURECPP_ASSERT_PRD_MESSAGE(polling_cycle_interval_ > std::chrono::milliseconds{0},
                           "InternalConfigProvider::OnChangedParameterSet() polling_cycle_interval must not be zero");

    last_updated_parameter_set_names_.reserve(max_samples_limit_);

    polling_thread_ = score::cpp::jthread([this](const score::cpp::stop_token& stop_token) {
        std::unique_lock<std::mutex> polling_thread_lock{mutex_};
        while (not stop_token.stop_requested())
        {
            if (GetLastUpdatedParameterSetNewSamples())  // LCOV_EXCL_BR_LINE (the only 2 branches are covered in test)
            {
                decltype(last_updated_parameter_set_names_) parameter_set_names{};
                last_updated_parameter_set_names_.swap(parameter_set_names);
                polling_thread_lock.unlock();
                for (const auto& parameter_set_name : parameter_set_names)
                {
                    if (stop_token.stop_requested())
                    {
                        break;
                    }
                    on_changed_parameter_set_callback_(parameter_set_name);
                }
                polling_thread_lock.lock();
            }
            score::cpp::ignore = polling_routine_cv_.wait_for(
                polling_thread_lock, stop_token, polling_cycle_interval_, [this]() noexcept -> bool {
                    return not(last_updated_parameter_set_names_.empty());
                });
        }
    });
}

void InternalConfigProvider::StopParameterSetUpdatePollingRoutine() noexcept
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;
    if (polling_thread_.has_value())
    {
        score::cpp::ignore = polling_thread_->request_stop();
        polling_thread_.reset();
    }
}

void InternalConfigProvider::CheckParameterSetUpdates() noexcept
{
    logger_.LogDebug() << "InternalConfigProvider::" << __func__;

    const std::unique_lock<std::mutex> lock{mutex_};
    if (GetLastUpdatedParameterSetNewSamples())
    {
        polling_routine_cv_.notify_one();
    }
}

bool InternalConfigProvider::GetLastUpdatedParameterSetNewSamples()
{
    /// @brief This method get from proxy last updated samples of parameter sets.
    /// @details Assumption of use.
    /// mutex_ should be locked before call.

    logger_.LogDebug() << "InternalConfigProvider::" << __func__;

    if (on_changed_parameter_set_callback_.empty())
    {
        logger_.LogWarn() << "InternalConfigProvider::" << __func__ << ": Callback empty";
        return false;
    }

    const auto callback{[this](auto sample_ptr) {
        // move used to clear cache in which it calls reset method to return memory_ptr_ to backend
        const auto value = std::move(sample_ptr);
        const std::string set_name{value->begin(), std::find(value->begin(), value->end(), 0)};
        score::cpp::ignore = last_updated_parameter_set_names_.insert(set_name);
    }};
    SCORE_LANGUAGE_FUTURECPP_PRECONDITION(max_samples_limit_ >= last_updated_parameter_set_names_.size());
    const std::size_t free_slots_in_samples_container = max_samples_limit_ - last_updated_parameter_set_names_.size();
    const auto get_new_samples_result =
        proxy_->last_updated_parameter_set.GetNewSamples(callback, free_slots_in_samples_container);
    if (not get_new_samples_result.has_value())
    {
        logger_.LogError() << "InternalConfigProvider::" << __func__
                           << ": Failed to retrieve LastUpdatedParameterSet event samples: "
                           << get_new_samples_result.error().Message();
        return false;
    }
    if (!last_updated_parameter_set_names_.empty())
    {
        std::stringstream sstr;  // LCOV_EXCL_LINE tooling issue

        sstr << "[";
        for (const auto& f : last_updated_parameter_set_names_)
        {
            sstr << f << ", ";
        }
        score::cpp::ignore = sstr.seekp(-2, std::ios::cur);
        sstr << "]";
        logger_.LogInfo() << "InternalConfigProvider::" << __func__ << ": values: " << sstr.str();
    }
    return true;
}

}  // namespace config_provider
}  // namespace config_management
}  // namespace score
