"""跨分页读取插件数据仓储记录的通用工具。"""
from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.data import DataQuery, DataSort, RecordDTO


@dataclass(frozen=True, slots=True)
class RecordCollection:
    """分页读取后的完整记录集合。

    Attributes:
        records: 全部分页记录组成的元组。
        total: 实际读取到的记录条数。
    """

    records: tuple[RecordDTO, ...]
    total: int


def read_all(repository, query: DataQuery = DataQuery()) -> RecordCollection:
    """按固定页大小循环读取仓储，直到取完全部匹配记录。

    Args:
        repository: 插件数据仓储对象，需实现 list 方法。
        query: 过滤、谓词与排序条件；排序未含 id 时自动追加以保证翻页稳定。

    Returns:
        包含全部记录与总数的 RecordCollection。
    """
    rows = []
    page = 1
    ordering = query.ordering
    if not any(sort.field == "id" for sort in ordering):
        ordering = (*ordering, DataSort("id"))
    while True:
        result = repository.list(DataQuery(filters=query.filters, predicate=query.predicate, ordering=ordering, page=page, page_size=100, include=query.include, select=query.select))
        rows.extend(result.records)
        if page * 100 >= result.total or not result.records:
            return RecordCollection(tuple(rows), len(rows))
        page += 1
