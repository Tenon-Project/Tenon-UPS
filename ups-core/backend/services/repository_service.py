from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.data import DataQuery, DataSort, RecordDTO


@dataclass(frozen=True, slots=True)
class RecordCollection:
    records: tuple[RecordDTO, ...]
    total: int


def read_all(repository, query: DataQuery = DataQuery()) -> RecordCollection:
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
