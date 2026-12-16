The models used across Lookyloo and Lacus, allows to validate before submission,
it also make sure we have the same objects everywhere.

## Interactive captures

`CaptureSettings(interactive=True, url=...)` requests a live browser session.
This mode requires depth zero and cannot be combined with `remote_headfull`.
`general_timeout_in_sec` controls the session lifetime.

```python
from lookyloo_models import interactive_action

command = interactive_action.validate_python(
    {"action": "click", "selector": "#options", "x": 54, "y": 34}
)
wire = command.model_dump_json(exclude_none=True)
schema = interactive_action.json_schema()
```

The discriminated union rejects extra arguments, unsupported actions and
invalid coordinates. The client, API and worker use the same schema.
Run `python -m unittest discover -s tests` in the installed environment.
