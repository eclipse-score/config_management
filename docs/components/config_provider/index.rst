..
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

ConfigProvider
##############

.. document:: ConfigProvider
   :id: doc__config_management_config_provider
   :status: draft
   :version: 1
   :safety: ASIL_B
   :security: YES
   :realizes: wp__component_arch[version==1]
   :belongs_to: feat__config_mgmt

Client applications use the ``ConfigProvider`` library as the communication channel to
``ConfigDaemon`` to get ``ParameterSet`` instances directly or to subscribe to parameter sets and
get notified when they are updated. It keeps an in-memory cache of parameter sets and uses a
polling-based update notification for deterministic runtime behavior.

Further information:

- `Detailed design <https://github.com/eclipse-score/config_management/blob/main/score/config_management/config_provider/detailed_design/README_score.md>`_
- `Component requirements <https://github.com/eclipse-score/config_management/tree/main/requirements/component_requirements/config_provider>`_
