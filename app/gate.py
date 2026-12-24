"""127.0.0.1 で受けた接続を、ラボの中のサービスへ渡すだけの中継。

portal は接続先を利用者が決められるので、インターネットや LAN への経路が無いネットワークだけに置き、入口をここに分けている。
"""
import asyncio

ROUTES = {8000: ("portal", 8000), 9000: ("netsim", 9000)}


async def copy(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except OSError:
        writer.close()


def relay(host, port):
    async def handle(client_reader, client_writer):
        try:
            reader, writer = await asyncio.open_connection(host, port)
        except OSError:
            client_writer.close()
            return
        await asyncio.gather(copy(client_reader, writer), copy(reader, client_writer))
        writer.close()
        client_writer.close()

    return handle


async def main():
    servers = [await asyncio.start_server(relay(*target), "0.0.0.0", port) for port, target in ROUTES.items()]
    await asyncio.gather(*(s.serve_forever() for s in servers))


asyncio.run(main())
