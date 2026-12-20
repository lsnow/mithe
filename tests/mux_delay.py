"""Bounded loopback delay and test-only transport cuts, not a congestion simulator."""
import asyncio
from concurrent.futures import Future
from contextlib import contextmanager
import socket
import threading

from loopback import HOST


async def forward(reader, writer, delay):
    # Timestamp at arrival so successive chunks can be in flight together.
    loop = asyncio.get_running_loop()
    queue = asyncio.Queue(256)

    async def collect():
        while True:
            data = await reader.read(65536)
            await queue.put((loop.time() + delay, data))
            if not data:
                return

    async def deliver():
        while True:
            due, data = await queue.get()
            if due > loop.time():
                await asyncio.sleep(due - loop.time())
            if not data:
                writer.write_eof()
                return
            writer.write(data)
            await writer.drain()

    await together(collect(), deliver())


async def together(*coroutines):
    # Preserve a clean half-close but stop both sides on failure or shutdown.
    tasks = [asyncio.create_task(coro) for coro in coroutines]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@contextmanager
def delayed(port, milliseconds, on_connect=None):
    ready = Future()

    async def accept(reader, writer):
        upstream = None
        try:
            remote, upstream = await asyncio.open_connection(HOST, port)
            for out in (writer, upstream):
                out.get_extra_info('socket').setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if on_connect is not None:
                # Hand the test a thread-safe cut for just this TCP pair. Do
                # not parse TLS or depend on the client's slot ordering.
                loop = asyncio.get_running_loop()

                def cut():
                    loop.call_soon_threadsafe(writer.transport.abort)
                    loop.call_soon_threadsafe(upstream.transport.abort)

                on_connect(cut)
            delay = milliseconds / 1000
            await together(forward(reader, upstream, delay), forward(remote, writer, delay))
        except OSError:
            pass  # Either side can disconnect during teardown.
        finally:
            writer.close()
            if upstream:
                upstream.close()

    async def serve():
        stop = asyncio.Event()
        async with await asyncio.start_server(accept, HOST, 0) as server:
            ready.set_result((server.sockets[0].getsockname()[1], asyncio.get_running_loop(), stop))
            await stop.wait()

    def run():
        try:
            asyncio.run(serve())
        except Exception as error:
            if ready.done():
                raise
            ready.set_exception(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    local, loop, stop = ready.result(timeout=5)
    try:
        yield local
    finally:
        loop.call_soon_threadsafe(stop.set)
        thread.join(5)
        if thread.is_alive():
            raise RuntimeError('loopback delay thread did not exit')
