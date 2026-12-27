import pytest

from elastic_transport.client_utils import client_meta_version


def test_client_meta_version_error_names_the_version():
    with pytest.raises(ValueError, match="'x1'"):
        client_meta_version("x1")
