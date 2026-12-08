from alembic import context
from services.api.db import engine_for, admit_runtime_connection
from services.api.settings import Settings

config = getattr(context, 'config', None)
attributes = {} if config is None else config.attributes
injected = {'connection', 'runtime_engine', 'runtime_settings', 'runtime_admitted'}
if injected.intersection(attributes):
    if not injected.issubset(attributes):
        raise ValueError("Paired explicit migration runtime required")
    connection, engine, settings, admitted = (attributes[name] for name in
        ('connection', 'runtime_engine', 'runtime_settings', 'runtime_admitted'))
    if type(admitted) is not tuple or len(admitted) != 2:
        raise ValueError("Explicit migration transaction required")
    admit_runtime_connection(settings, engine, connection, admitted=admitted)
    if connection.in_transaction() is not True:
        raise ValueError("Explicit migration transaction required")
    context.configure(connection=connection)
    with context.begin_transaction():
        context.run_migrations()
    admit_runtime_connection(settings, engine, connection, admitted=admitted)
else:
    settings = Settings.from_env()
    if settings is None:
        raise RuntimeError("OMNIFORGE_CONFIG is required")
    engine = engine_for(settings)
    failed = False
    try:
        with engine.connect() as connection:
            context.configure(connection=connection)
            with context.begin_transaction():
                context.run_migrations()
    except BaseException:
        failed = True
        raise
    finally:
        try:
            engine.dispose()
        except BaseException:
            if not failed:
                raise
