from datetime import datetime

import pytest

from siem import generator, parsers

START = datetime(2026, 11, 22)


@pytest.fixture(scope="session")
def log_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("logs")
    generator.generate(d, start=START)
    return d


@pytest.fixture(scope="session")
def events(log_dir):
    return parsers.ingest([log_dir], year=2026)
