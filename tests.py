import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, mock_open, patch

from flask import session
from requests.exceptions import HTTPError

os.environ["CONFIG"] = "config.TestingConfig"
os.environ["DATABASE_URI"] = "sqlite:///:memory:"
os.environ["SECRET_KEY"] = "test-secret"
os.environ["WHITELIST_JSON"] = "whitelist.json"

import lti  # noqa: E402
import utils  # noqa: E402


class UtilsTestCase(unittest.TestCase):
    def test_slugify_normalizes_text(self):
        cases = {
            "Hello World": "hello-world",
            "  Faculty & Staff  ": "faculty-staff",
            "Already_slugged-name": "already_slugged-name",
            "": "",
            None: "none",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(utils.slugify(value), expected)

    def test_get_tool_info_finds_tool_and_sets_category(self):
        whitelist = {
            "Teaching": [{"name": "gradebook", "display_name": "Gradebook"}],
            "Other": [{"name": "calendar", "display_name": "Calendar"}],
        }

        result = utils.get_tool_info(whitelist, "gradebook")

        self.assertEqual(result["category"], "Teaching")
        self.assertEqual(result["display_name"], "Gradebook")

    def test_get_tool_info_returns_none_for_unknown_tool(self):
        self.assertIsNone(utils.get_tool_info({"Teaching": []}, "missing"))

    def test_filter_tool_list_filters_sorts_and_formats_tools(self):
        whitelist = {
            "Teaching": [
                {
                    "name": "first",
                    "display_name": "First",
                    "screenshot": "first.png",
                    "is_launchable": True,
                },
                {
                    "name": "second",
                    "display_name": "Second",
                    "screenshot": "second.png",
                    "is_launchable": True,
                },
            ]
        }
        first = SimpleNamespace(
            name="first",
            id=10,
            course_navigation=True,
            get_sessionless_launch_url=MagicMock(return_value="https://canvas/first"),
        )
        second = SimpleNamespace(
            name="second",
            id=20,
            get_sessionless_launch_url=MagicMock(return_value="https://canvas/second"),
        )

        course = MagicMock()
        course.get_external_tools.return_value = [second, first]
        canvas = MagicMock()
        canvas.get_course.return_value = course

        with (
            lti.app.test_request_context(),
            patch("utils.open", mock_open(read_data=json.dumps(whitelist))),
            patch("utils.Canvas", return_value=canvas),
        ):
            lti.app.config["BASE_URL"] = "https://canvas.example/"
            result, categories = utils.filter_tool_list(123, "token")

        self.assertEqual(categories, ["Teaching"])
        self.assertEqual(
            [tool["name"] for tool in result["Teaching"]],
            ["first", "second"],
        )
        self.assertTrue(result["Teaching"][0]["lti_course_navigation"])
        self.assertEqual(
            result["Teaching"][0]["sessionless_launch_url"],
            "https://canvas/first",
        )
        self.assertEqual(
            result["Teaching"][0]["screenshot"],
            "screenshots/first.png",
        )
        first.get_sessionless_launch_url.assert_called_once_with(
            launch_type="course_navigation"
        )

    def test_filter_tool_list_rejects_empty_whitelist(self):
        with (
            lti.app.test_request_context(),
            patch("utils.open", mock_open(read_data="{}")),
        ):
            with self.assertRaisesRegex(ValueError, "whitelist.json is empty"):
                utils.filter_tool_list(123, "token")


class LtiTestCase(unittest.TestCase):
    def setUp(self):
        lti.app.config.update(
            TESTING=True,
            SECRET_KEY="test-secret",
            BASE_URL="https://canvas.example/",
            API_URL="https://canvas.example/api/v1/",
            OAUTH2_ID="client-id",
            OAUTH2_URI="https://app.example/oauthlogin",
            OAUTH2_KEY="client-secret",
            GOOGLE_ANALYTICS="GA-test",
            TOOL_TITLE="Faculty Tools",
            THEME_DIR="",
        )
        self.client = lti.app.test_client()

    def test_lti_required_rejects_request_without_launch_session(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 401)
        self.assertIn(b"Unauthorized", response.data)

    def test_lti_required_rejects_non_staff_member(self):
        with lti.app.test_client() as client:
            with client.session_transaction() as flask_session:
                flask_session["launch_id"] = "launch"
                flask_session["roles"] = [
                    "http://purl.imsglobal.org/vocab/lis/v2/membership#Learner"
                ]
            response = client.get("/")
        self.assertEqual(response.status_code, 401)
        self.assertIn(b"must be faculty", response.data)

    def test_lti_required_allows_staff_member(self):
        @lti.lti_required(role="staff")
        def staff_only():
            return "allowed", 200

        with lti.app.test_request_context():
            session["launch_id"] = "launch"
            session["roles"] = [
                "http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"
            ]
            response = staff_only()
        self.assertEqual(response, ("allowed", 200))

    def test_template_slugify_filter(self):
        with lti.app.test_request_context():
            self.assertEqual(lti.app.jinja_env.filters["slugify"]("A & B"), "a-b")

    def test_xml_route_returns_application_xml(self):
        response = self.client.get("/xml/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/xml", response.content_type)

    def test_lti_config_route_returns_json_and_domain(self):
        response = self.client.get("/lticonfig/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("application/json", response.content_type)

    def test_status_reports_expected_shape(self):
        with (
            lti.app.test_request_context(),
            patch("lti.requests.get") as mock_get,
            patch.object(lti.db.session, "query") as mock_query,
        ):
            mock_response = MagicMock(status_code=200)
            mock_response.text = "Faculty Tools"
            mock_response.headers = {"Content-Type": "application/xml"}
            mock_get.return_value = mock_response
            mock_query.return_value.all.return_value = [(1,)]

            response = lti.status()

        payload = json.loads(response.get_data(as_text=True))
        self.assertIn("tool", payload)
        self.assertIn("checks", payload)
        self.assertEqual(
            set(payload["checks"]),
            {"index", "xml", "db", "dev_key"},
        )

    def test_refresh_access_token_success_updates_user(self):
        user = MagicMock(
            refresh_key="old-refresh",
            expires_in=1,
            user_id=42,
        )
        response = MagicMock()
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "access_token": "new-access",
            "refresh_token": "new-refresh",
            "expires_in": 3600,
        }
        response.url = "https://canvas.example/login/oauth2/token"
        response.status_code = 200

        with (
            patch("lti.requests.post", return_value=response),
            patch("lti.time.time", return_value=1000),
            patch.object(lti.db.session, "commit") as commit,
        ):
            result = lti.refresh_access_token(user)

        self.assertEqual(result["access_token"], "new-access")
        self.assertEqual(result["refresh_token"], "new-refresh")
        self.assertEqual(result["expiration_date"], 4600)
        self.assertEqual(user.refresh_key, "new-refresh")
        self.assertEqual(user.expires_in, 4600)
        commit.assert_called_once()

    def test_refresh_access_token_returns_none_on_http_error(self):
        user = MagicMock(refresh_key="bad-refresh")
        response = MagicMock()
        response.raise_for_status.side_effect = HTTPError("bad refresh")

        with (
            patch("lti.requests.post", return_value=response),
            self.assertLogs(lti.app.logger, level="ERROR") as logs,
        ):
            result = lti.refresh_access_token(user)

        self.assertIn("Failed refresh", logs.records[0].getMessage())
        self.assertIsInstance(logs.records[0].exc_info[1], HTTPError)
        self.assertEqual(
            result,
            {"access_token": None, "expiration_date": None, "refresh_token": None},
        )

    def test_refresh_access_token_returns_none_for_invalid_json(self):
        user = MagicMock(refresh_key="bad-refresh")
        response = MagicMock()
        response.raise_for_status.return_value = None
        response.json.side_effect = ValueError("invalid json")

        with (
            patch("lti.requests.post", return_value=response),
            self.assertLogs(lti.app.logger, level="ERROR") as logs,
        ):
            result = lti.refresh_access_token(user)

        self.assertIn("Unable to load JSON response", logs.records[0].getMessage())
        self.assertIsInstance(logs.records[0].exc_info[1], ValueError)
        self.assertEqual(
            result,
            {"access_token": None, "expiration_date": None, "refresh_token": None},
        )

    def test_get_sessionless_url_for_course_navigation(self):
        user = MagicMock(api_key="token")
        response = MagicMock(status_code=200)
        response.json.return_value = {"url": "https://canvas.example/sessionless"}

        with lti.app.test_request_context():
            session["canvas_user_id"] = 42
            session["course_id"] = 123
            query = MagicMock()
            query.filter_by.return_value.first.return_value = user
            with (
                patch("lti.Users.query", new=query),
                patch("lti.requests.get", return_value=response),
            ):
                result = lti.get_sessionless_url("99", "True")

        self.assertEqual(result, "https://canvas.example/sessionless")

    def test_get_sessionless_url_falls_back_for_standard_launch(self):
        user = MagicMock(api_key="token")
        response = MagicMock(status_code=200)
        response.json.return_value = {"url": "https://canvas.example/fallback"}

        with lti.app.test_request_context():
            session["canvas_user_id"] = 42
            session["course_id"] = 123
            query = MagicMock()
            query.filter_by.return_value.first.return_value = user
            with (
                patch("lti.Users.query", new=query),
                patch("lti.requests.get", return_value=response),
            ):
                result = lti.get_sessionless_url("99", "False")

        self.assertEqual(result, "https://canvas.example/fallback")
