"""Scope transport diagnostics to the supervised Workbench event loop."""
import asyncio


def observe(loop, report):
    previous = loop.get_exception_handler()

    def classify(active, context):
        error = context.get("exception")
        # This callback runs after the transport has gone away. The cause and
        # the outcome of any write cannot be inferred from the reset alone.
        if (isinstance(error, ConnectionResetError) and getattr(error, "winerror", None) == 10054
                and "_call_connection_lost" in str(context.get("message", ""))):
            report("Local transport reset (Windows 10054) during disconnect. "
                   "Check saved results before retrying an interrupted write.", failed=True)
        elif previous is not None:
            previous(active, context)
        else:
            active.default_exception_handler(context)

    loop.set_exception_handler(classify)


def serve(server, listener, report):
    # Use the same configured loop factory and serve coroutine as Server.run.
    with asyncio.Runner(loop_factory=server.config.get_loop_factory()) as runner:
        observe(runner.get_loop(), report)
        runner.run(server.serve(sockets=[listener]))
