import pytest
from pathlib import Path

from src.config import settings
from src.database.connection import init_db, close_db


@pytest.fixture(scope="session", autouse=True)
async def _init_test_db(tmp_path_factory):
	test_dir: Path = tmp_path_factory.mktemp("soc_mcp_tests")
	db_path = test_dir / "test_soc_db.sqlite"

	settings.database_url = f"sqlite+aiosqlite:///{db_path}"
	settings.generate_mock_data = False

	await init_db()
	yield
	await close_db()
