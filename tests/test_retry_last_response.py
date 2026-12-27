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
