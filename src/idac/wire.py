"""Schemas for JSON entering the client."""

from typing import Annotated, Literal

from pydantic import BeforeValidator, Field, JsonValue, StrictBool, TypeAdapter
from typing_extensions import TypedDict

# Literal compares by equality. At a JSON boundary, 0 and 1 are numbers.
_strict_bool = BeforeValidator(TypeAdapter(StrictBool).validate_python)
StrictTrue = Annotated[Literal[True], _strict_bool]
StrictFalse = Annotated[Literal[False], _strict_bool]


class PreviewReceipt(TypedDict):
    before: JsonValue
    after: JsonValue
    result: JsonValue
    preview: StrictTrue
    persisted: StrictFalse
    preview_mode: Literal["undo", "rollback"]


PREVIEW_RECEIPT = TypeAdapter(PreviewReceipt)
LOCAL_PLAN = TypeAdapter(Annotated[list[dict[str, JsonValue]], Field(min_length=1)])
