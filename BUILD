# *******************************************************************************
# Copyright (c) 2025 Contributors to the Eclipse Foundation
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

load("@score_docs_as_code//:docs.bzl", "docs")
load("@score_tooling//:defs.bzl", "copyright_checker", "dash_license_checker", "setup_starpls")
load("@score_tooling//third_party/format:macros.bzl", "use_format_targets")
load("//:project_config.bzl", "PROJECT_CONFIG")

# The LLVM coverage pipeline (//tools/coverage) resolves the workspace root
# through MODULE.bazel at report time.
exports_files(["MODULE.bazel"])

# The product SBOM (//tools/sbom) reads module versions from MODULE.bazel.lock.
exports_files(
    ["MODULE.bazel.lock"],
    visibility = ["//tools/sbom:__pkg__"],
)

# Product SBOM, defined in //tools/sbom so that this package loads no dev dependency:
# it holds the docs and must load when Config Management is not the root module.
alias(
    name = "sbom_product",
    actual = "//tools/sbom:sbom_product",
    tags = ["manual"],
    visibility = ["//visibility:public"],
)

setup_starpls(
    name = "starpls_server",
    visibility = ["//visibility:public"],
)

copyright_checker(
    name = "copyright",
    srcs = [
        "BUILD",
        "MODULE.bazel",
        "src",
        "tests",
    ],
    config = "@score_tooling//cr_checker/resources:config",
    template = "@score_tooling//cr_checker/resources:templates",
    visibility = ["//visibility:public"],
)

dash_license_checker(
    src = "//examples:cargo_lock",
    file_type = "",  # let it auto-detect based on project_config
    project_config = PROJECT_CONFIG,
    visibility = ["//visibility:public"],
)

# Add target for formatting checks
use_format_targets()

docs(
    external_needs = [
        "@score_platform//:needs_json_file",
        "@score_process_description//:needs_json_file",
    ],
    source_dir = "docs",
)
