..
   # *******************************************************************************
   # Copyright (c) 2024 Contributors to the Eclipse Foundation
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


Config Management
=================

This repository is the `Eclipse S-CORE <https://eclipse.dev/score/>`_ implementation of the
`Configuration Management feature <https://eclipse-score.github.io/score/main/features/configuration/config_mgmt/index.html>`_.
It centralizes the storage, verification and update of configuration parameters on the target
and provides them to client applications.

The module is developed following the
`Eclipse S-CORE Process Description <https://github.com/eclipse-score/process_description>`_
as a dependable element with integrity level ASIL-B.

.. toctree::
   :hidden:
   :caption: Dependable Element

   docs/sphinx/config_management_index/index

Feature Documentation
---------------------

The Feature documentation covers the requirements, assumptions and architecture of Configuration
Management on feature level:

- :doc:`/docs/sphinx/config_management_index/assumed_system`: assumed system requirements and
  assumptions of use.
- :doc:`/docs/sphinx/config_management_index/software_arch`: feature requirements, static design
  and dependability analysis (failure modes and safety measures).

Module Documentation
--------------------

The Module documentation covers the module-level view of the dependable element:

- :doc:`/docs/sphinx/config_management_index/index`: overview of the dependable element.
- :doc:`/docs/sphinx/config_management_index/traceability`: LOBSTER traceability report between
  feature requirements, component requirements, architecture, unit tests and assumptions of use.
- Release notes: `Config Management releases <https://github.com/eclipse-score/config_management/releases>`_
  on GitHub.

Component Documentation
-----------------------

The module consists of the following components, see
:doc:`/docs/sphinx/config_management_index/components` for their requirements and units:

- **ConfigDaemon**: owns the on-target parameter database, loads and persists parameter sets
  through plugins and offers them via IPC
  (`detailed design <https://github.com/eclipse-score/config_management/blob/main/score/config_management/config_daemon/detailed_design/README.md>`__).
- **ConfigProvider**: client library through which applications get and subscribe to parameter
  sets provided by ConfigDaemon
  (`detailed design <https://github.com/eclipse-score/config_management/blob/main/score/config_management/config_provider/detailed_design/README_score.md>`__).

Quick Start - Building and Testing
----------------------------------

Run the unit tests on the host:

.. code-block:: bash

   bazel test --config=host_gcc -- //score/config_management/... -//score/config_management/dependability/...

Build this documentation (output in ``_build/``):

.. code-block:: bash

   bazel run //:docs
