from alembic import command


def test_models_match_migrations(engine, alembic_cfg):
    # `engine` has already run `upgrade head` on the test DB. check() compares
    # that schema with models.py and raises if a migration is missing.
    command.check(alembic_cfg)
