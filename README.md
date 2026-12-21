The models used across Lookyloo and Lacus, allows to validate before submission,
it also make sure we have the same objects everywhere.

## Interactive captures

`CaptureSettings(interactive=True, url=...)` requests a live browser session.
This mode requires depth zero and cannot be combined with `remote_headfull`.
`general_timeout_in_sec` controls the session lifetime.

```python
from lookyloo_models import InteractiveBatch

batch = InteractiveBatch.model_validate({"commands": [
    {"action": "click", "selector": "#options", "x": 54, "y": 34},
    {"action": "get_html"}
]})
wire = batch.model_dump_json(exclude_none=True)
schema = InteractiveBatch.model_json_schema()
```

The discriminated union rejects extra arguments, unsupported actions and
invalid coordinates. A batch contains 1–32 commands with distinct IDs.
The queue and execution budget is capped at 60 seconds. The client, API and worker use the same schema.
Run `python -m unittest discover -s tests` in the installed environment.
