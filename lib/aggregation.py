from typing import Sequence, Optional, Iterable

from lib.masking import mask_list


# Person fields that are masked via mask_list
PERSON_MASKED_FIELDS: list[str] = [
    "id", "name", "receiver", "nickname",
    "phone", "email",
    "qq", "weibo",
    "address", "car", "contact", "company",
]


def build_masked_aggregation(persons: Sequence) -> dict[str, list[str]]:
    """Build a dict of masked, deduplicated field values from a sequence of Person objects."""
    result: dict[str, list[str]] = {}
    for field in PERSON_MASKED_FIELDS:
        result[field] = mask_list(field, (getattr(p, field) for p in persons))
    result["source"] = list({
        p.source_obj.source
        for p in persons
        if p.source_obj and p.source_obj.source
    })
    return result


def clean_str_set(values: Iterable[Optional[str]]) -> list[str]:
    return list({
        v.strip()
        for v in values
        if v and str(v).strip()
    })


def clean_int_set(values: Iterable) -> list[int]:
    result = set()
    for v in values:
        try:
            if v is not None and str(v).strip():
                result.add(int(v))
        except (TypeError, ValueError):
            continue
    return list(result)


def clean_id_set(values: Iterable) -> list[str]:
    return list({
        str(v)
        for v in values
        if v is not None
    })