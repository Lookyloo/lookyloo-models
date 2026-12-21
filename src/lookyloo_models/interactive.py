"""Wire format shared by the client, the API and the browser worker."""
from __future__ import annotations

from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, TypeAdapter, model_validator


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    command_id: str = Field(default_factory=lambda: str(uuid4()), pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    timeout_ms: int = Field(default=10_000, ge=1, le=60_000)


Selector = Annotated[str, Field(min_length=1, max_length=4096, pattern=r"\S")]


class PageCommand(Command):
    action: Literal["get_url", "get_html", "screenshot", "reload", "go_back"]


class ElementCommand(Command):
    action: Literal["screenshot_element", "get_image", "get_text", "check", "hover", "wait_for_selector"]
    selector: Selector


class Click(Command):
    action: Literal["click"]
    selector: Selector | None = None
    x: float | None = Field(default=None, ge=0, le=1_000_000)
    y: float | None = Field(default=None, ge=0, le=1_000_000)

    @model_validator(mode="after")
    def check_position(self) -> Click:
        if (self.x is None) != (self.y is None) or (self.x is None and not self.selector):
            raise ValueError("click requires a selector, both coordinates, or both")
        return self


class Fill(Command):
    action: Literal["fill"]
    selector: Selector
    value: str = Field(max_length=65_536)


class Press(Command):
    action: Literal["press"]
    selector: Selector | None = None
    key: str = Field(min_length=1, max_length=128)


class GetAttribute(Command):
    action: Literal["get_attribute"]
    selector: Selector
    name: str = Field(min_length=1, max_length=256)


class Goto(Command):
    action: Literal["goto"]
    url: HttpUrl


class WaitForURL(Command):
    action: Literal["wait_for_url"]
    url: str = Field(min_length=1, max_length=4096)


InteractiveAction = Annotated[
    PageCommand | ElementCommand | Click | Fill | Press | GetAttribute | Goto | WaitForURL,
    Field(discriminator="action"),
]
interactive_action: TypeAdapter[InteractiveAction] = TypeAdapter(InteractiveAction)


class InteractiveBatch(BaseModel):
    """One ordered request. A single action is a batch of length one."""

    model_config = ConfigDict(extra="forbid", strict=True)
    commands: list[InteractiveAction] = Field(min_length=1, max_length=32)
    timeout_ms: int = Field(default=60_000, ge=1, le=60_000)

    @model_validator(mode="after")
    def unique_commands(self) -> InteractiveBatch:
        if len({c.command_id for c in self.commands}) != len(self.commands):
            raise ValueError("Duplicate command ID in batch")
        return self

    @property
    def deadline_ms(self) -> int:
        """Bound queue and execution time, preserving a single command's timeout."""
        return min(self.timeout_ms, sum(c.timeout_ms for c in self.commands))
