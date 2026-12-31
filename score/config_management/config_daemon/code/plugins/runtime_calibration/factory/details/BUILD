# *******************************************************************************
# Copyright (c) 2026 Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
# *******************************************************************************

load("@rules_cc//cc:defs.bzl", "cc_library")
load("@score_baselibs//:bazel/unit_tests.bzl", "cc_gtest_unit_test", "cc_unit_test_suites_for_host_and_qnx")
load("@score_baselibs//score/language/safecpp:toolchain_features.bzl", "COMPILER_WARNING_FEATURES")

[
    cc_library(
        name = "factory_impl" + name,
        testonly = test_only,
        srcs = [
            "factory_impl.cpp",
        ],
        hdrs = [
            "factory_impl.h",
        ],
        features = COMPILER_WARNING_FEATURES,
        tags = tags,
        visibility = ["//score/config_management/config_daemon/code:__subpackages__"],
        deps = [
            "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory:interface",
            "@score_communication//score/mw/service:factory",
        ] + dep,
    )
    for name, dep, tags, test_only in [
        (
            "",
            [
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:calibration_update_observer_impl",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory:interface",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/services:config_calibration_service_factory",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/details:service_toggler_impl",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/details:config_calibration_service_reactor_impl",
            ],
            [
                "FFI",
            ],
            False,
        ),
        (
            "_for_test",
            [
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:calibration_update_observer_impl",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory:interface",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/services:config_calibration_service_factory_for_unit_test",
                "//score/config_management/config_daemon/code/services:mock",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/services/details:config_calibration_service_reactor_impl",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/service_toggler/details:service_toggler_impl_for_unit_test",
                "//score/config_management/config_daemon/code/plugins/runtime_calibration/calibration_update_observer:mock",
            ],
            [],
            True,
        ),
    ]
]

cc_gtest_unit_test(
    name = "factory_impl_test",
    srcs = [
        "factory_impl_test.cpp",
    ],
    features = COMPILER_WARNING_FEATURES,
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__"],
    deps = [
        ":factory_impl_for_test",
        "//score/config_management/config_daemon/code/data_model:parameterset_collection_mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/factory/project_factory:mock",
        "//score/config_management/config_daemon/code/plugins/runtime_calibration/services:config_calibration_service_skeleton_fake_for_unit_test",
        "//score/config_management/config_daemon/code/services:mock",
    ],
)

cc_unit_test_suites_for_host_and_qnx(
    name = "unit_tests",
    cc_unit_tests = [":factory_impl_test"],
    visibility = ["//score/config_management/config_daemon/code/plugins/runtime_calibration:__subpackages__"],
)
