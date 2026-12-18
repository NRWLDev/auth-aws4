import io
import logging

import pytest


@pytest.fixture
def aws4_debug_logs():
    """Capture the aws4 logger's debug output (pytest's logging plugin is disabled for this project)."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("aws4")
    level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        yield stream
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)
