from pathlib import Path


def test_postgres_init_sql_and_compose_contract():
    root = Path(__file__).parents[2]
    sql = (root / "infrastructure" / "postgres" / "init.sql").read_text(
        encoding="utf-8"
    )
    for col in (
        "last_name",
        "first_name",
        "middle_name",
        "phone_number",
        "role",
        "email",
        "password",
        "blocked_message",
        "blocked_stage",
        "block_reason",
    ):
        assert col in sql
    for val in ("админ", "пользователь", "алгоритм", "нейросеть"):
        assert val in sql
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert (
        "postgres:" in compose and "postgres-data:" in compose and "init.sql" in compose
    )
