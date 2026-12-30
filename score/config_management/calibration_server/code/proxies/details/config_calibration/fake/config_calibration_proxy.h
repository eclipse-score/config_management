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

#ifndef SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_FAKE_CONFIG_CALIBRATION_PROXY_H
#define SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_FAKE_CONFIG_CALIBRATION_PROXY_H

#include "score/config_management/lib/mw_com_types/config_calibration_type.h"

#include "score/mw/com/impl/com_error.h"
#include "score/result/result.h"

#include <memory>
#include <string>
#include <tuple>
#include <utility>

namespace score::config_management::calibration_server
{

class ConfigCalibrationProxy
{
  public:
    using Name = config_management::mw_com_types::ParameterSetName;
    using Payload = config_management::mw_com_types::ParameterSetPayload;
    using Result = config_management::mw_com_types::UpdateParameterSetResult;
    using Allocator = score::memory::shared::PolymorphicOffsetPtrAllocator<std::uint8_t>;
    using Arguments = std::tuple<std::unique_ptr<Name>, std::unique_ptr<Payload>>;

    struct Method
    {
        bool fail_allocate{false};
        bool fail_call{false};
        Result response{Result::kOk};
        std::size_t calls{0U};
        std::string name;
        std::string payload;
        std::unique_ptr<Name> name_buffer;
        std::unique_ptr<Payload> payload_buffer;

        score::Result<Arguments> Allocate()
        {
            if (fail_allocate)
            {
                return score::MakeUnexpected<Arguments>(
                    score::mw::com::impl::MakeError(score::mw::com::impl::ComErrc::kBindingFailure));
            }
            if (!name_buffer)
            {
                name_buffer = std::make_unique<Name>(Allocator{});
                payload_buffer = std::make_unique<Payload>(Allocator{});
            }
            return Arguments{std::move(name_buffer), std::move(payload_buffer)};
        }

        score::Result<std::unique_ptr<Result>> operator()(std::unique_ptr<Name> new_name,
                                                          std::unique_ptr<Payload> new_payload)
        {
            name_buffer = std::move(new_name);
            payload_buffer = std::move(new_payload);
            if (fail_call)
            {
                return score::MakeUnexpected<std::unique_ptr<Result>>(
                    score::mw::com::impl::MakeError(score::mw::com::impl::ComErrc::kBindingFailure));
            }
            ++calls;
            name.assign(reinterpret_cast<const char*>(name_buffer->Data()), name_buffer->size());
            payload.assign(reinterpret_cast<const char*>(payload_buffer->Data()), payload_buffer->size());
            return std::make_unique<Result>(response);
        }
    };

    Method update_parameter_set;
};

}  // namespace score::config_management::calibration_server

#endif  // SCORE_CONFIG_MANAGEMENT_CALIBRATION_SERVER_CODE_PROXIES_DETAILS_CONFIG_CALIBRATION_FAKE_CONFIG_CALIBRATION_PROXY_H
