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
#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_CONFIG_PROVIDER_MOCK_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_CONFIG_PROVIDER_MOCK_H

#include "score/config_management/config_provider/code/config_provider/config_provider.h"

#include "score/result/result.h"

#include <gmock/gmock.h>

#include <score/memory.hpp>

#include <atomic>
#include <string_view>

namespace score
{
namespace config_management
{
namespace config_provider
{

class ConfigProviderMock final : public ConfigProvider
{
  public:
    ConfigProviderMock();
    ~ConfigProviderMock() noexcept override;

    /// @brief Returns the most recently created, still alive mock or nullptr if there is none.
    /// A unit test uses this to configure the mock the code under test obtained from a fake factory.
    static ConfigProviderMock* GetLastCreated() noexcept;

    MOCK_METHOD(score::Result<std::shared_ptr<const ParameterSet>>,
                GetParameterSet,
                (const std::string_view set_name),
                (override));
    MOCK_METHOD(score::Result<std::shared_ptr<const ParameterSet>>,
                GetParameterSet,
                (const std::string_view set_name, const std::optional<std::chrono::milliseconds> timeout),
                (override));
    MOCK_METHOD(ParameterSetMap,
                GetParameterSetsByNameList,
                (const score::cpp::pmr::vector<std::string_view>& set_names,
                 const std::optional<std::chrono::milliseconds> timeout),
                (override));
    MOCK_METHOD(score::Result<void>,
                OnChangedParameterSet,
                (const std::string& set_name, OnChangedParameterSetCallback&& callback),
                (noexcept, override));
    MOCK_METHOD(score::Result<void>,
                OnChangedParameterSetCbk,
                (std::string_view set_name, OnChangedParameterSetCallback&& callback),
                (noexcept, override));
    MOCK_METHOD(InitialQualifierState,
                GetInitialQualifierState,
                (const std::optional<std::chrono::milliseconds> timeout),
                (const, override));
    MOCK_METHOD(score::Result<void>, OnQualificationComplete, (QualificationCompleteCallback callback), (override));
    MOCK_METHOD(score::Result<void>, CheckParameterSetUpdates, (), (const, noexcept, override));
    MOCK_METHOD(bool,
                WaitUntilConnected,
                (const std::chrono::milliseconds, const score::cpp::stop_token&),
                (noexcept, override));
    MOCK_METHOD(std::size_t, GetCachedParameterSetsCount, (), (const, noexcept, override));

  private:
    inline static std::atomic<ConfigProviderMock*> gLastCreated{nullptr};

    std::shared_ptr<const ParameterSet> parameter_set_;
    score::json::Any root_json_;
};

}  // namespace config_provider
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_PROVIDER_CODE_CONFIG_PROVIDER_CONFIG_PROVIDER_MOCK_H
