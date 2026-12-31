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

#ifndef SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_SKELETON_FAKE_H
#define SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_SKELETON_FAKE_H

#include "score/config_management/lib/mw_com_types/config_calibration_type.h"

#include "score/mw/com/impl/com_error.h"
#include "score/result/result.h"

#include <functional>
#include <memory>
#include <utility>

namespace score
{
namespace config_management
{
namespace config_daemon
{
namespace runtime_calibration
{

struct ConfigCalibrationSkeletonFakeState
{
    using Handler = std::function<void(config_management::mw_com_types::UpdateParameterSetResult&,
                                       const config_management::mw_com_types::ParameterSetName&,
                                       const config_management::mw_com_types::ParameterSetPayload&)>;

    Handler update_parameter_set_handler{};
    bool offered{false};
    bool fail_registration{false};
    bool fail_offer{false};
};

namespace fake_config_calibration_skeleton_detail
{

class Base
{
  public:
    Base() : state_{std::make_shared<ConfigCalibrationSkeletonFakeState>()} {}

    score::Result<void> OfferService()
    {
        if (state_->fail_offer)
        {
            return score::MakeUnexpected(score::mw::com::impl::ComErrc::kBindingFailure);
        }
        state_->offered = true;
        return {};
    }

    void StopOfferService()
    {
        state_->offered = false;
    }

    std::shared_ptr<ConfigCalibrationSkeletonFakeState> GetState() const
    {
        return state_;
    }

  private:
    std::shared_ptr<ConfigCalibrationSkeletonFakeState> state_;
};

template <typename Signature>
class Method
{
  public:
    Method(Base& base, const char*) : state_{base.GetState()} {}

    template <typename Handler>
    score::Result<void> RegisterHandler(Handler&& handler)
    {
        if (state_->fail_registration)
        {
            return score::MakeUnexpected(score::mw::com::impl::ComErrc::kBindingFailure);
        }
        state_->update_parameter_set_handler = std::forward<Handler>(handler);
        return {};
    }

  private:
    std::shared_ptr<ConfigCalibrationSkeletonFakeState> state_;
};

struct Trait
{
    using Base = fake_config_calibration_skeleton_detail::Base;
    template <typename Signature>
    using Method = fake_config_calibration_skeleton_detail::Method<Signature>;
};

}  // namespace fake_config_calibration_skeleton_detail

class ConfigCalibrationSkeleton
    : public config_management::ConfigCalibrationInterface<fake_config_calibration_skeleton_detail::Trait>
{
  public:
    static bool& FailCreate()
    {
        static bool fail_create{false};
        return fail_create;
    }

    static score::Result<ConfigCalibrationSkeleton> Create(const score::mw::com::InstanceSpecifier&)
    {
        if (FailCreate())
        {
            return score::MakeUnexpected<ConfigCalibrationSkeleton>(score::mw::com::impl::ComErrc::kBindingFailure);
        }
        return ConfigCalibrationSkeleton{};
    }

    std::shared_ptr<ConfigCalibrationSkeletonFakeState> GetState() const
    {
        return Base::GetState();
    }

  private:
    using Base = config_management::ConfigCalibrationInterface<fake_config_calibration_skeleton_detail::Trait>;
};

}  // namespace runtime_calibration
}  // namespace config_daemon
}  // namespace config_management
}  // namespace score

#endif  // SCORE_CONFIG_MANAGEMENT_CONFIG_DAEMON_CODE_PLUGINS_RUNTIME_CALIBRATION_SERVICES_CONFIG_CALIBRATION_SERVICE_SKELETON_FAKE_H
