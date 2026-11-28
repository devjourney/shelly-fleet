import asyncio
from collections.abc import Awaitable, Callable, Iterable
from typing import TypeVar

T = TypeVar("T")
R = TypeVar("R")


async def gather_limited(
    items: Iterable[T],
    worker: Callable[[T], Awaitable[R]],
    *,
    limit: int,
) -> list[R]:
    sem = asyncio.Semaphore(limit)

    async def run_one(item: T) -> R:
        async with sem:
            return await worker(item)

    return await asyncio.gather(*(run_one(item) for item in items))
