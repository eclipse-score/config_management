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

#include "score/config_management/calibration_server/code/app/calibration_server.h"

#include "score/config_management/calibration_server/code/factory/factory_mock.h"
#include "score/config_management/calibration_server/code/proxies/config_calibration_proxy_mock.h"
#include "score/config_management/calibration_server/code/request_handler/request_handler_mock.h"
#include "score/config_management/calibration_server/code/rest_controller/rest_controller_mock.h"
#include "score/config_management/config_provider/code/config_provider/config_provider_mock.h"
#include "score/mw/service/find_service_strategy.h"
#include "score/mw/service/proxy_needs_factory.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <score/memory.hpp>

#include <memory>

namespace score
{
namespace config_management
{
namespace calibration_server
{
namespace test
{

namespace
{

using testing::_;
using testing::ByMove;
using testing::Return;

const char* gArgs[]{"CalibrationServer"};

auto gDummyContext = score::mw::lifecycle::ApplicationContext(1, gArgs);

constexpr const std::int32_t kExitCodeSuccess{0};
constexpr const std::int32_t kExitCodeFailure{1};

template <typename ProxyBase, typename ProxyMock>
class AdaptiveFakeStrategy : public mw::service::FindServiceStrategy<ProxyBase>
{
  public:
    using typename mw::service::FindServiceStrategy<ProxyBase>::OnServiceFoundCallback;

    void StartFind(std::unique_ptr<OnServiceFoundCallback> on_found) override
    {
        SCORE_LANGUAGE_FUTURECPP_ASSERT(on_found != nullptr);
        if (gIsValid)
        {
            auto proxy = std::make_unique<ProxyMock>();
            (*on_found)(std::move(proxy));
        }
    }

    void StopFind() noexcept override {}

    static bool gIsValid;
};

template <typename ProxyBase, typename ProxyMock>
bool AdaptiveFakeStrategy<ProxyBase, ProxyMock>::gIsValid{true};

using ConfigCalibrationProxyAdaptiveStrategy =
    AdaptiveFakeStrategy<IConfigCalibrationProxy, ConfigCalibrationProxyMock>;

}  // namespace

class CalibrationServerFixture : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        factory_mock_ = std::make_unique<FactoryMock>();
        config_calibration_proxy_mock_ = std::make_unique<ConfigCalibrationProxyMock>();
        config_provider_mock_ =
            score::cpp::pmr::make_unique<score::config_management::config_provider::ConfigProviderMock>(memory_resource_);
        request_handler_mock_ = std::make_unique<RequestHandlerMock>();
        rest_controller_mock_ = std::make_unique<RestControllerMock>();

        ConfigCalibrationProxyAdaptiveStrategy::gIsValid = true;
    }

    void TearDown() override
    {
        ConfigCalibrationProxyAdaptiveStrategy::gIsValid = true;
    }

    void FactoryDefaultSetup();

    score::cpp::pmr::memory_resource* memory_resource_ = score::cpp::pmr::get_default_resource();
    std::unique_ptr<FactoryMock> factory_mock_;
    std::unique_ptr<ConfigCalibrationProxyMock> config_calibration_proxy_mock_;
    score::cpp::pmr::unique_ptr<score::config_management::config_provider::ConfigProviderMock> config_provider_mock_;
    std::unique_ptr<RequestHandlerMock> request_handler_mock_;
    std::unique_ptr<RestControllerMock> rest_controller_mock_;
    std::unique_ptr<CalibrationServer> calibration_server_app_;
};

void CalibrationServerFixture::FactoryDefaultSetup()
{
    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(
            ByMove(score::mw::service::ProxyNeedsFactory<score::mw::service::ProxyNeeds<IConfigCalibrationProxy>>::Create<
                   ConfigCalibrationProxyAdaptiveStrategy>())));

    EXPECT_CALL(*config_provider_mock_, WaitUntilConnected(_, _)).WillOnce(Return(true));

    EXPECT_CALL(*factory_mock_, CreateConfigProvider(_)).WillOnce(Return(ByMove(std::move(config_provider_mock_))));

    EXPECT_CALL(*factory_mock_, CreateRequestHandler(_, _, _))
        .WillOnce(Return(ByMove(std::move(request_handler_mock_))));

    EXPECT_CALL(*factory_mock_, CreateRestController(_, _)).WillOnce(Return(ByMove(std::move(rest_controller_mock_))));
}

TEST_F(CalibrationServerFixture, CalibrationServerAppInitializeSuccess)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Initialize()");
    RecordProperty("Description",
                   "This test ensures that Initialize returns kExitCodeSuccess after CalibrationServer creation");

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));

    ASSERT_EQ(calibration_server_app_->Initialize(gDummyContext), kExitCodeSuccess);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppRunSucceed)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that Initialize and Run would succeed, when factory can create necessary "
                   "components and all services are available");

    EXPECT_CALL(*rest_controller_mock_, Initialize());
    EXPECT_CALL(*rest_controller_mock_, Run());
    EXPECT_CALL(*rest_controller_mock_, Deinitialize());

    FactoryDefaultSetup();

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    ASSERT_EQ(calibration_server_app_->Initialize(gDummyContext), kExitCodeSuccess);
    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeSuccess);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppFailedToCreateConfigCalibrationProxy)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that Run would return fail, when ConfigCalibrationProxy Extract returns nullptr");

    ConfigCalibrationProxyAdaptiveStrategy::gIsValid = false;

    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(
            ByMove(score::mw::service::ProxyNeedsFactory<score::mw::service::ProxyNeeds<IConfigCalibrationProxy>>::Create<
                   ConfigCalibrationProxyAdaptiveStrategy>())));

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    calibration_server_app_->Initialize(gDummyContext);

    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeFailure);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppFailsWhenProxyNeedsCannotBeCreated)
{
    RecordProperty("DerivationTechnique", "Error guessing based on knowledge or experience");
    RecordProperty("TestType", "Fault injection test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description", "Verifies that startup fails when proxy needs could not be created.");

    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(ByMove(score::Result<ConfigCalibrationProxyNeeds>{
            score::Unexpected{MakeError(CalibrationServerError::kMiddlewareError)}})));
    EXPECT_CALL(*factory_mock_, CreateConfigProvider(_)).Times(0);
    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    ASSERT_EQ(calibration_server_app_->Initialize(gDummyContext), kExitCodeSuccess);
    EXPECT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeFailure);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppFailedToCreateConfigProvider)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that Run would return fail, when ConfigProvider cannot be created");

    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(
            ByMove(score::mw::service::ProxyNeedsFactory<score::mw::service::ProxyNeeds<IConfigCalibrationProxy>>::Create<
                   ConfigCalibrationProxyAdaptiveStrategy>())));

    EXPECT_CALL(*factory_mock_, CreateConfigProvider(_)).WillOnce(Return(ByMove(nullptr)));

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    calibration_server_app_->Initialize(gDummyContext);

    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeFailure);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppFailedConfigProviderConnection)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that Run would return fail, when ConfigProvider connection times out");

    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(
            ByMove(score::mw::service::ProxyNeedsFactory<score::mw::service::ProxyNeeds<IConfigCalibrationProxy>>::Create<
                   ConfigCalibrationProxyAdaptiveStrategy>())));

    EXPECT_CALL(*config_provider_mock_, WaitUntilConnected(_, _)).WillOnce(Return(false));

    EXPECT_CALL(*factory_mock_, CreateConfigProvider(_)).WillOnce(Return(ByMove(std::move(config_provider_mock_))));

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    calibration_server_app_->Initialize(gDummyContext);

    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeFailure);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppFailedToCreateRequestHandler)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that Run would return fail, when RequestHandler cannot be created");

    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(
            ByMove(score::mw::service::ProxyNeedsFactory<score::mw::service::ProxyNeeds<IConfigCalibrationProxy>>::Create<
                   ConfigCalibrationProxyAdaptiveStrategy>())));

    EXPECT_CALL(*config_provider_mock_, WaitUntilConnected(_, _)).WillOnce(Return(true));

    EXPECT_CALL(*factory_mock_, CreateConfigProvider(_)).WillOnce(Return(ByMove(std::move(config_provider_mock_))));

    EXPECT_CALL(*factory_mock_, CreateRequestHandler(_, _, _)).WillOnce(Return(ByMove(nullptr)));

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    calibration_server_app_->Initialize(gDummyContext);

    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeFailure);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppFailedToCreateRestController)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that Run would return fail, when RestController cannot be created");

    EXPECT_CALL(*factory_mock_, CreateConfigCalibrationProxy())
        .WillOnce(Return(
            ByMove(score::mw::service::ProxyNeedsFactory<score::mw::service::ProxyNeeds<IConfigCalibrationProxy>>::Create<
                   ConfigCalibrationProxyAdaptiveStrategy>())));

    EXPECT_CALL(*config_provider_mock_, WaitUntilConnected(_, _)).WillOnce(Return(true));

    EXPECT_CALL(*factory_mock_, CreateConfigProvider(_)).WillOnce(Return(ByMove(std::move(config_provider_mock_))));

    EXPECT_CALL(*factory_mock_, CreateRequestHandler(_, _, _))
        .WillOnce(Return(ByMove(std::move(request_handler_mock_))));

    EXPECT_CALL(*factory_mock_, CreateRestController(_, _)).WillOnce(Return(ByMove(nullptr)));

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    calibration_server_app_->Initialize(gDummyContext);

    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeFailure);
}

TEST_F(CalibrationServerFixture, CalibrationServerAppRunSucceedWithValidRestController)
{
    RecordProperty("DerivationTechnique", "Analyzing architecture and design");
    RecordProperty("TestType", "Interface test");
    RecordProperty("Verifies", "::score::config_management::calibration_server::CalibrationServer::Run()");
    RecordProperty("Description",
                   "This test ensures that all RestController lifecycle methods are called in correct order");

    auto* const rest_controller_raw = rest_controller_mock_.get();
    FactoryDefaultSetup();

    {
        testing::InSequence seq;
        EXPECT_CALL(*rest_controller_raw, Initialize());
        EXPECT_CALL(*rest_controller_raw, Run());
        EXPECT_CALL(*rest_controller_raw, Deinitialize());
    }

    calibration_server_app_ = std::make_unique<CalibrationServer>(std::move(factory_mock_));
    score::cpp::stop_source source;
    source.request_stop();

    ASSERT_EQ(calibration_server_app_->Initialize(gDummyContext), kExitCodeSuccess);
    ASSERT_EQ(calibration_server_app_->Run(source.get_token()), kExitCodeSuccess);
}

}  // namespace test
}  // namespace calibration_server
}  // namespace config_management
}  // namespace score
