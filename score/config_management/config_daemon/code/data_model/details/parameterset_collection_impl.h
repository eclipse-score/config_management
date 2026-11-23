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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_DATA_MODEL_DETAILS_PARAMETERSET_COLLECTION_IMPL_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_DATA_MODEL_DETAILS_PARAMETERSET_COLLECTION_IMPL_H

#include "score/config_management/config_daemon/code/data_model/parameterset_collection.h"

#include "score/mw/log/logger.h"
#include "score/result/result.h"

#include <score/optional.hpp>
#include <score/string.hpp>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace data_model
{

using ::score::config_management::config_daemon::ParameterSetQualifier;

class ParameterSet;
class ParameterSetCollection final
    : public ::score::config_management::config_daemon::data_model::IParameterSetCollection
{
  public:
    ParameterSetCollection() noexcept;
    ~ParameterSetCollection() noexcept override = default;
    ParameterSetCollection(ParameterSetCollection&&) = delete;
    ParameterSetCollection(const ParameterSetCollection&) = delete;

    ParameterSetCollection& operator=(ParameterSetCollection&&) = delete;
    ParameterSetCollection& operator=(const ParameterSetCollection&) = delete;

    score::Result<void> Insert(const score::cpp::string_view set_name,
                               const score::cpp::string_view parameter_name,
                               score::json::Any&& parameter_value) noexcept override;
    bool InsertOrAssign(const score::cpp::string_view set_name,
                        const score::cpp::string_view parameter_name,
                        score::json::Any&& parameter_value) noexcept override;
    score::Result<std::size_t> GetParameterCount(const score::cpp::string_view set_name) const noexcept override;
    score::Result<score::json::Any> GetParameterFromSet(const score::cpp::string_view set_name,
                                                        const score::cpp::string_view parameter_name) const override;
    score::Result<score::cpp::pmr::string> GetParameterSet(const std::string_view set_name) const override;
    score::Result<void> UpdateParameterSet(const score::cpp::string_view set_name, const score::cpp::string_view set) override;
    bool SetCalibratable(const score::cpp::string_view set_name, const bool is_calibratable) const noexcept override;

    score::Result<ParameterSetQualifier> GetParameterSetQualifier(const score::cpp::string_view set_name) const override;
    score::Result<void> SetParameterSetQualifier(const score::cpp::string_view set_name,
                                                 const ParameterSetQualifier qualifier) override;

    score::Result<score::json::Object> GetParameterSetCollectionAsJson() const noexcept override;

  private:
    score::Result<std::shared_ptr<ParameterSet>> Find(const std::string_view set_name) const noexcept;
    /// @brief Returns the set with the given name, creating it if it doesn't exist. Caller must hold mutex_.
    std::shared_ptr<ParameterSet> FindOrCreate(const score::cpp::string_view set_name) noexcept;

    score::mw::log::Logger& logger_;
    mutable std::mutex mutex_;
    std::unordered_map<score::cpp::pmr::string, std::shared_ptr<ParameterSet>> parameter_sets_;
};

}  // namespace data_model
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_DATA_MODEL_DETAILS_PARAMETERSET_COLLECTION_IMPL_H
