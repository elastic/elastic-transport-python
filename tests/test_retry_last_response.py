#  Licensed to Elasticsearch B.V. under one or more contributor
#  license agreements. See the NOTICE file distributed with
#  this work for additional information regarding copyright
#  ownership. Elasticsearch B.V. licenses this file to you under
#  the Apache License, Version 2.0 (the "License"); you may
#  not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
# 	http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing,
#  software distributed under the License is distributed on an
#  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
#  KIND, either express or implied.  See the License for the
#  specific language governing permissions and limitations
#  under the License.

import pytest

from elastic_transport import AsyncTransport, ConnectionError, NodeConfig, Transport
from tests.conftest import AsyncDummyNode, DummyNode


def node_configs():
    return [
        NodeConfig("http", "localhost", 80, _extras={"status": 503}),
        NodeConfig(
            "http", "localhost", 81, _extras={"exception": ConnectionError("error!")}
        ),
    ]


def test_last_response_returned_when_retry_cannot_connect():
    t = Transport(
        node_configs(),
        node_class=DummyNode,
        randomize_nodes_in_pool=False,
        max_retries=1,
    )

    assert t.perform_request("GET", "/").meta.status == 503


@pytest.mark.asyncio
async def test_async_last_response_returned_when_retry_cannot_connect():
    t = AsyncTransport(
        node_configs(),
        node_class=AsyncDummyNode,
        randomize_nodes_in_pool=False,
        max_retries=1,
    )

    assert (await t.perform_request("GET", "/")).meta.status == 503
