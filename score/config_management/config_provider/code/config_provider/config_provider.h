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
#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_CONFIG_PROVIDER_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_CONFIG_PROVIDER_H

#include "score/config_management/config_provider/code/config_provider/initial_qualifier_state_types.h"

#include "score/config_management/config_provider/code/parameter_set/parameter_set.h"

#include "score/result/result.h"

#include <score/memory_resource.hpp>
#include <score/stop_token.hpp>
#include <score/unordered_map.hpp>
#include <optional>
#include <string_view>

namespace score
{
namespace config_management
{
namespace config_provider
{

using OnChangedParameterSetCallback = score::cpp::callback<void(std::shared_ptr<const ParameterSet>)>;
using QualificationCompleteCallback = score::cpp::callback<void()>;
using ParameterSetMap = score::cpp::pmr::unordered_map<score::cpp::pmr::string, score::Result<std::shared_ptr<const ParameterSet>>>;

class ConfigProvider
{
  public:
    ConfigProvider() = default;

    ConfigProvider(const ConfigProvider&) = delete;
    ConfigProvider(ConfigProvider&&) = delete;

    ConfigProvider& operator=(const ConfigProvider&) & = delete;
    ConfigProvider& operator=(ConfigProvider&&) = delete;

    virtual ~ConfigProvider() noexcept = default;

    /**
     * Gets the parameter set by the set's name
     */
    [[deprecated(
        "DEPRECATION: This method should be called in "
        "conjunction with a timeout value instead.")]] virtual score::Result<std::shared_ptr<const ParameterSet>>
    GetParameterSet(const std::string_view set_name) = 0;
    virtual score::Result<std::shared_ptr<const ParameterSet>> GetParameterSet(
        const std::string_view set_name,
        const std::optional<std::chrono::milliseconds> timeout) = 0;

    virtual ParameterSetMap GetParameterSetsByNameList(const score::cpp::pmr::vector<std::string_view>& set_names,
                                                       const std::optional<std::chrono::milliseconds> timeout) = 0;

    virtual score::Result<void> OnChangedParameterSet(const std::string& set_name,
                                                      OnChangedParameterSetCallback&& callback) noexcept = 0;

    virtual score::Result<void> OnChangedParameterSetCbk(std::string_view set_name,
                                                         OnChangedParameterSetCallback&& callback) noexcept = 0;

    /// @brief Returns the last received InitialQualifierState without waiting for a new value.
    /// Returns kUndefined if the internal provider is not available or no state has been received.
    /// @param timeout Retained for API compatibility; does not wait for a new sample.
    virtual InitialQualifierState GetInitialQualifierState(
        const std::optional<std::chrono::milliseconds> timeout) const = 0;

    /// Registers a callback to be notified when qualification of all parameters is complete.
    ///
    /// If connected and qualification is already complete, callback is invoked synchronously,
    /// before this method returns. If the internal provider is not available, registration
    /// is deferred until it becomes available. Later notifications run from an internal thread.
    /// Subsequent changes to a completed qualification result invoke the callback again;
    /// updates while qualification is in progress do not invoke it.
    /// Only one callback can be registered per provider instance. The callback receives no arguments.
    /// The callback is passed by value, so a moved callback is consumed even on failure.
    ///
    /// The callback in itself shall not block the execution thread.
    /// The callback shall have only minimal execution time, because otherwise delays or blocking
    /// can occur in the underlying communication's transport runtime.
    ///
    /// A deferred registration failure is logged after connection; it does not disconnect
    /// the provider. Availability notification does not guarantee callback registration is complete.
    ///
    /// @return kEmptyCallbackProvided if callback is empty.
    /// @return kCallbackAlreadySet if a callback is pending or the internal provider rejects a duplicate.
    /// @return Other errors reported by the internal provider when registering while connected.
    virtual score::Result<void> OnQualificationComplete(QualificationCompleteCallback callback) = 0;

    virtual bool WaitUntilConnected(const std::chrono::milliseconds timeout,
                                    const score::cpp::stop_token& stop_token) noexcept = 0;
    [[nodiscard]] virtual score::Result<void> CheckParameterSetUpdates() const noexcept = 0;
    virtual std::size_t GetCachedParameterSetsCount() const noexcept = 0;
};

}  // namespace config_provider
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_CONFIG_PROVIDER_H
