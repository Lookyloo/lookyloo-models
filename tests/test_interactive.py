import unittest

from pydantic import ValidationError

from lookyloo_models import CaptureSettings, CaptureSettingsError, interactive_action


class InteractiveModelsTest(unittest.TestCase):
    def test_settings_round_trip(self) -> None:
        self.assertFalse(CaptureSettings(url="https://example.test/").interactive)
        settings = CaptureSettings(url="https://example.test/", interactive=True)
        redis_data = {key: str(value) for key, value in settings.redis_dump().items()}
        self.assertTrue(CaptureSettings.model_validate(redis_data).interactive)

    def test_incompatible_modes(self) -> None:
        for conflict in ({"depth": 1}, {"remote_headfull": True}, {"general_timeout_in_sec": 0}):
            with self.subTest(conflict=conflict), self.assertRaises(CaptureSettingsError):
                CaptureSettings.model_validate({"url": "https://example.test/", "interactive": True, **conflict})

    def test_action_round_trip(self) -> None:
        for payload in [
            {"action": "click", "selector": "#submit"},
            {"action": "click", "selector": "#image", "x": 0, "y": 17},
            {"action": "click", "x": 5, "y": 10},
            {"action": "goto", "url": "https://example.test/"},
            {"action": "fill", "selector": "#q", "value": ""},
        ]:
            with self.subTest(payload=payload):
                command = interactive_action.validate_python(payload)
                self.assertEqual(interactive_action.validate_json(command.model_dump_json()), command)

    def test_invalid_actions(self) -> None:
        for payload in [
            {"action": "click"},
            {"action": "click", "x": 1},
            {"action": "click", "x": -1, "y": 5},
            {"action": "click", "x": 3, "y": float("inf")},
            {"action": "click", "selector": "  "},
            {"action": "screenshot", "selector": "#img"},
            {"action": "get_html", "command_id": "bad:id"},
            {"action": "get_url", "timeout_ms": 0},
            {"action": "goto", "url": "file:///test"},
            {"action": "evaluate"},
        ]:
            with self.subTest(payload=payload), self.assertRaises(ValidationError):
                interactive_action.validate_python(payload)
