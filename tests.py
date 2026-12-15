import json
import os
import time
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, PropertyMock, mock_open, patch

from flask import session
from requests.exceptions import HTTPError
from sqlalchemy.engine import make_url

os.environ["CONFIG"] = "config.TestingConfig"
os.environ["DATABASE_URI"] = "sqlite:///:memory:"
os.environ["SECRET_KEY"] = "test-secret"
os.environ["WHITELIST_JSON"] = "whitelist.json"

import lti  # noqa: E402
import utils  # noqa: E402

TEST_CLOCK = SimpleNamespace(
    time=lambda: 1000, strftime=time.strftime, localtime=time.localtime
)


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

    def test_filter_tool_list_skips_unknown_and_does_not_launch_disabled_tools(self):
        whitelist = {
            "Teaching": [
                {"name": "disabled", "display_name": "Disabled", "screenshot": "d.png"}
            ],
            "Empty": [],
        }
        disabled = SimpleNamespace(
            name="disabled", id=7, get_sessionless_launch_url=MagicMock()
        )
        unknown = SimpleNamespace(name="unknown", id=8)
        canvas = MagicMock()
        canvas.get_course.return_value.get_external_tools.return_value = [
            unknown,
            disabled,
        ]
        with (
            lti.app.test_request_context(),
            patch("utils.open", mock_open(read_data=json.dumps(whitelist))),
            patch("utils.Canvas", return_value=canvas) as canvas_factory,
        ):
            result, categories = utils.filter_tool_list(123, "token")

        canvas_factory.assert_called_once_with(lti.app.config["BASE_URL"], "token")
        canvas.get_course.assert_called_once_with(123)
        canvas.get_course.return_value.get_external_tools.assert_called_once_with(
            include_parents=True
        )
        self.assertEqual(categories, ["Teaching", "Empty"])
        self.assertEqual(list(result), ["Teaching"])
        self.assertEqual(result["Teaching"][0]["id"], 7)
        self.assertFalse(result["Teaching"][0]["lti_course_navigation"])
        self.assertIsNone(result["Teaching"][0]["sessionless_launch_url"])
        disabled.get_sessionless_launch_url.assert_not_called()

    def test_filter_tool_list_rejects_invalid_json(self):
        with (
            lti.app.test_request_context(),
            patch("utils.open", mock_open(read_data="not json")),
            self.assertRaises(json.JSONDecodeError),
        ):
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

    def prepare_database(self):
        with lti.app.app_context():
            url = lti.db.engine.url
            if url.drivername != "sqlite" or url.database != ":memory:":
                raise RuntimeError("Tests require an in-memory SQLite database")
            lti.db.create_all()

        def cleanup():
            with lti.app.app_context():
                lti.db.session.remove()
                lti.db.drop_all()

        self.addCleanup(cleanup)

    def add_user(self, expires_in=2000, api_key="old-access"):
        with lti.app.app_context():
            lti.db.session.add(lti.Users(42, "old-refresh", expires_in, api_key))
            lti.db.session.commit()

    def staff_session(self):
        with self.client.session_transaction() as state:
            state.update(
                launch_id="launch",
                canvas_user_id="42",
                course_id="123",
                roles=["http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"],
            )

    def test_user_repr_includes_user_id(self):
        user = lti.Users(42, "refresh-token", 1000, "api-key")
        self.assertEqual(repr(user), "<User 42>")

    def test_get_launch_data_storage_uses_app_cache(self):
        with patch("lti.FlaskCacheDataStorage") as storage_class:
            storage = lti.get_launch_data_storage()
        storage_class.assert_called_once_with(lti.cache)
        self.assertIs(storage, storage_class.return_value)

    def test_prepare_database_rejects_non_memory_databases(self):
        for database_url in ("sqlite:///example.db", "postgresql://localhost/example"):
            with self.subTest(database_url=database_url), lti.app.app_context():
                engine = SimpleNamespace(url=make_url(database_url))
                with (
                    patch.object(
                        type(lti.db),
                        "engine",
                        new_callable=PropertyMock,
                        return_value=engine,
                    ),
                    patch.object(lti.db, "create_all") as create_all,
                    patch.object(lti.db, "drop_all") as drop_all,
                    patch.object(self, "addCleanup") as add_cleanup,
                ):
                    with self.assertRaisesRegex(
                        RuntimeError, "Tests require an in-memory SQLite database"
                    ):
                        self.prepare_database()
                    create_all.assert_not_called()
                    drop_all.assert_not_called()
                    add_cleanup.assert_not_called()

    def test_cli_generate_keys_creates_and_reuses_keyset(self):
        self.prepare_database()
        runner = lti.app.test_cli_runner()
        key = MagicMock()
        key.exportKey.return_value = b"private-key"
        key.publickey.return_value.exportKey.return_value = b"public-key"
        with patch("cli.RSA.generate", return_value=key) as generate:
            result = runner.invoke(args=["generate_keys"], input="1\n")
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIn("Created new key set", result.output)
            self.assertIn("Keys created.", result.output)
            result = runner.invoke(args=["generate_keys"], input="2\n1\n")
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertIn("1 - 1 keys", result.output)
            self.assertIn("Using key set: 1", result.output)

        self.assertEqual(generate.call_count, 2)
        generate.assert_called_with(4096)
        with lti.app.app_context():
            self.assertEqual(lti.KeySet.query.count(), 1)
            keys = lti.Key.query.order_by(lti.Key.id).all()
            self.assertEqual(len(keys), 2)
            for stored in keys:
                self.assertEqual(stored.key_set_id, 1)
                self.assertEqual(stored.private_key, b"private-key")
                self.assertEqual(stored.public_key, b"public-key")
                self.assertEqual(stored.alg, "RS256")

    def test_cli_generate_keys_rejects_invalid_selection_and_missing_keyset(self):
        self.prepare_database()
        runner = lti.app.test_cli_runner()
        for input_text, message in (
            ("3\n", "Invalid option '3'"),
            ("2\n999\n", "Unable to find keyset with key set ID '999'"),
        ):
            with (
                self.subTest(input_text=input_text),
                patch("cli.RSA.generate") as generate,
            ):
                result = runner.invoke(args=["generate_keys"], input=input_text)
                self.assertEqual(result.exit_code, 0, result.output)
                self.assertIn(message, result.output)
                self.assertIn("Unable to get valid keyset", result.output)
                generate.assert_not_called()
        with lti.app.app_context():
            self.assertEqual(lti.KeySet.query.count(), 0)
            self.assertEqual(lti.Key.query.count(), 0)

    def test_cli_register_creates_registrations_and_rejects_duplicates(self):
        self.prepare_database()
        with lti.app.app_context():
            lti.db.session.add(lti.KeySet())
            lti.db.session.commit()
        runner = lti.app.test_cli_runner()

        result = runner.invoke(args=["register"], input="1\nclient-1\n1\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Created new registration", result.output)
        self.assertIn("1 - 0 keys", result.output)

        result = runner.invoke(
            args=["register"],
            input="4\nhttps://canvas.example\nclient-2\n1\n",
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Other Canvas Platform", result.output)

        result = runner.invoke(args=["register"], input="1\nclient-1\n1\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("already exists", result.output)

        with lti.app.app_context():
            registrations = lti.Registration.query.order_by(lti.Registration.id).all()
            self.assertEqual(len(registrations), 2)
            self.assertEqual(registrations[0].issuer, "https://canvas.instructure.com")
            self.assertEqual(registrations[0].key_set_id, 1)
            self.assertEqual(
                registrations[1].platform_login_auth_endpoint,
                "https://canvas.example/api/lti/authorize_redirect",
            )
            self.assertEqual(
                registrations[1].platform_service_auth_endpoint,
                "https://canvas.example/login/oauth2/token",
            )
            self.assertEqual(
                registrations[1].platform_jwks_endpoint,
                "https://canvas.example/api/lti/security/jwks",
            )

    def test_cli_register_rejects_invalid_platforms(self):
        self.prepare_database()
        runner = lti.app.test_cli_runner()
        for choice in ("0", "5", "invalid"):
            with self.subTest(choice=choice):
                result = runner.invoke(args=["register"], input=f"{choice}\n")
                self.assertEqual(result.exit_code, 0, result.output)
                self.assertIn(f"Invalid option '{choice}'", result.output)
        with lti.app.app_context():
            self.assertEqual(lti.Registration.query.count(), 0)

    def test_cli_register_missing_keyset_reports_error(self):
        self.prepare_database()
        result = lti.app.test_cli_runner().invoke(
            args=["register"], input="1\nclient\n999\n"
        )
        self.assertIn("Unable to find keyset with key set ID '999'", result.output)
        self.assertNotEqual(result.exit_code, 0)
        self.assertIsInstance(result.exception, AttributeError)
        with lti.app.app_context():
            self.assertEqual(lti.Registration.query.count(), 0)

    def test_cli_deploy_creates_deployment_and_rejects_unknown_registration(self):
        self.prepare_database()
        with lti.app.app_context():
            keyset = lti.KeySet()
            lti.db.session.add(keyset)
            lti.db.session.flush()
            lti.db.session.add(
                lti.Registration(
                    issuer="https://issuer.example",
                    client_id="client",
                    platform_login_auth_endpoint="https://issuer.example/login",
                    platform_service_auth_endpoint="https://issuer.example/token",
                    platform_jwks_endpoint="https://issuer.example/jwks",
                    key_set_id=keyset.id,
                )
            )
            lti.db.session.commit()
        runner = lti.app.test_cli_runner()
        result = runner.invoke(args=["deploy"], input="999\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Unable to find registration with ID '999'", result.output)

        result = runner.invoke(args=["deploy"], input="1\ndeployment-123\n")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("1 - client https://issuer.example", result.output)
        self.assertIn("(0 deployments)", result.output)
        self.assertIn("Added deployment 1 (deployment-123).", result.output)
        with lti.app.app_context():
            deployment = lti.Deployment.query.one()
            self.assertEqual(deployment.registration_id, 1)
            self.assertEqual(deployment.deployment_id, "deployment-123")

    def test_launch_populates_session_and_redirects_to_auth(self):
        launch = MagicMock()
        launch.get_launch_id.return_value = "launch-123"
        launch.get_launch_data.return_value = {
            "https://purl.imsglobal.org/spec/lti/claim/custom": {
                "canvas_course_id": "123",
                "canvas_user_id": "42",
            },
            "https://purl.imsglobal.org/spec/lti/claim/roles": ["instructor"],
        }
        with (
            patch("lti.get_lti_config", return_value=object()),
            patch("lti.get_launch_data_storage", return_value=object()),
            patch("lti.FlaskMessageLaunch", return_value=launch),
        ):
            response = self.client.post("/launch/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/auth"))
        with self.client.session_transaction() as state:
            self.assertEqual(state["launch_id"], "launch-123")
            self.assertEqual(state["course_id"], "123")
            self.assertEqual(state["canvas_user_id"], "42")
            self.assertEqual(state["roles"], ["instructor"])
            self.assertFalse(state["error"])

    def test_login_requires_target_and_redirects_through_oidc(self):
        with (
            patch("lti.get_lti_config", return_value=object()),
            patch("lti.get_launch_data_storage", return_value=object()),
            patch("lti.FlaskOIDCLogin") as oidc,
        ):
            with self.assertRaisesRegex(Exception, "target_link_uri"):
                self.client.get("/login/")
            oidc.assert_not_called()
            oidc.return_value.enable_check_cookies.return_value.redirect.return_value = (
                "redirected"
            )
            response = self.client.get("/login/?target_link_uri=https://app.example/")
        self.assertEqual(response.get_data(as_text=True), "redirected")
        oidc.return_value.enable_check_cookies.return_value.redirect.assert_called_once_with(
            "https://app.example/"
        )

    def test_get_lti_config_maps_registrations_and_decodes_keys(self):
        registration = SimpleNamespace(
            issuer="https://issuer.example",
            client_id="client",
            platform_login_auth_endpoint="https://issuer.example/login",
            platform_service_auth_endpoint="https://issuer.example/token",
            platform_jwks_endpoint="https://issuer.example/jwks",
            deployments=[SimpleNamespace(deployment_id="deployment")],
            key_set=SimpleNamespace(
                keys=[SimpleNamespace(private_key=b"private", public_key=b"public")]
            ),
        )
        query = MagicMock()
        query.all.return_value = [registration]
        with (
            lti.app.app_context(),
            patch("lti.Registration.query", new=query),
            patch("lti.ToolConfDict") as config_class,
        ):
            result = lti.get_lti_config()
        settings = config_class.call_args.args[0]
        self.assertEqual(settings[registration.issuer][0]["client_id"], "client")
        self.assertEqual(
            settings[registration.issuer][0]["deployment_ids"], ["deployment"]
        )
        result.set_private_key.assert_called_once_with(
            registration.issuer, "private", client_id="client"
        )
        result.set_public_key.assert_called_once_with(
            registration.issuer, "public", client_id="client"
        )

    def test_jwks_route_returns_config_keys(self):
        config = MagicMock()
        config.get_jwks.return_value = {"keys": [{"kid": "key-1"}]}
        with patch("lti.get_lti_config", return_value=config):
            response = self.client.get("/jwks/")
        self.assertEqual(response.json, {"keys": [{"kid": "key-1"}]})

    def test_theme_configuration_and_static_asset_filtering(self):
        with patch.dict(lti.app.config, {"THEME_DIR": "custom"}):
            self.assertEqual(
                lti.select_theme_dirs(), ["themes/custom/templates", "templates"]
            )
            with patch("lti.os.listdir", side_effect=[["main.css", "x.js"], OSError]):
                result = lti.theme_static_files_processor()
            self.assertEqual(
                result, {"theme_static_css": ["main.css"], "theme_static_js": []}
            )
        self.assertEqual(lti._slugify(None), "")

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
            patch("lti.time", new=TEST_CLOCK),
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

    def test_auth_redirects_new_user_to_canvas_oauth(self):
        self.prepare_database()
        self.staff_session()
        response = self.client.get("/auth")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            response.location,
            "https://canvas.example/login/oauth2/auth?client_id=client-id"
            "&response_type=code&redirect_uri=https://app.example/oauthlogin",
        )

    def test_auth_refreshes_expired_token_and_persists_rotation(self):
        self.prepare_database()
        self.add_user(expires_in=999)
        self.staff_session()
        token = {
            "access_token": "new-access",
            "refresh_token": "rotated-refresh",
            "expires_in": 300,
        }
        response_json = MagicMock()
        response_json.json.return_value = token
        with (
            patch("lti.time", new=TEST_CLOCK),
            patch("lti.requests.post", return_value=response_json) as post,
            patch("lti.requests.get") as get,
        ):
            response = self.client.get("/auth")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/")
        get.assert_not_called()
        self.assertEqual(post.call_args.kwargs["data"]["refresh_token"], "old-refresh")
        with lti.app.app_context():
            user = lti.Users.query.filter_by(user_id=42).one()
            self.assertEqual(
                (user.api_key, user.refresh_key, user.expires_in),
                ("new-access", "rotated-refresh", 1300),
            )
        with self.client.session_transaction() as state:
            self.assertEqual(state["expires_in"], 1300)

    def test_auth_refresh_failure_redirects_to_oauth(self):
        self.prepare_database()
        self.add_user(expires_in=999)
        self.staff_session()
        token_response = MagicMock()
        token_response.raise_for_status.side_effect = HTTPError("rejected")
        with (
            patch("lti.time", new=TEST_CLOCK),
            patch("lti.requests.post", return_value=token_response),
            self.assertLogs(lti.app.logger, level="ERROR"),
        ):
            response = self.client.get("/auth")
        self.assertIn("/login/oauth2/auth?", response.location)
        with lti.app.app_context():
            user = lti.Users.query.filter_by(user_id=42).one()
            self.assertEqual(
                (user.api_key, user.refresh_key), ("old-access", "old-refresh")
            )

    def test_auth_validates_unexpired_token(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        profile = MagicMock(status_code=200, headers={})
        with (
            patch("lti.time", new=TEST_CLOCK),
            patch("lti.requests.get", return_value=profile) as get,
            patch("lti.refresh_access_token") as refresh,
        ):
            response = self.client.get("/auth")
        self.assertEqual(response.location, "/")
        get.assert_called_once_with(
            "https://canvas.example/api/v1/users/42/profile",
            headers={"Authorization": "Bearer old-access"},
        )
        refresh.assert_not_called()

    def test_auth_rejected_unexpired_token_refreshes_or_reauthorizes(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        for token in (
            {"access_token": "new", "expiration_date": 2500, "refresh_token": None},
            {"access_token": None, "expiration_date": None, "refresh_token": None},
        ):
            with self.subTest(token=token):
                profile = MagicMock(status_code=401, headers={})
                with (
                    patch("lti.time", new=TEST_CLOCK),
                    patch("lti.requests.get", return_value=profile),
                    patch("lti.refresh_access_token", return_value=token) as refresh,
                ):
                    response = self.client.get("/auth")
                refresh.assert_called_once()
                if token["access_token"]:
                    self.assertEqual(response.location, "/")
                    with lti.app.app_context():
                        user = lti.Users.query.filter_by(user_id=42).one()
                        self.assertEqual(user.api_key, "new")
                        self.assertEqual(user.refresh_key, "old-refresh")
                else:
                    self.assertIn("/login/oauth2/auth?", response.location)

    def test_auth_rejected_unexpired_token_persists_rotated_refresh_token(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        profile = MagicMock(status_code=401, headers={})
        token = {
            "access_token": "new-access",
            "expiration_date": 2500,
            "refresh_token": "rotated-refresh",
        }
        with (
            patch("lti.time", new=TEST_CLOCK),
            patch("lti.requests.get", return_value=profile) as get,
            patch("lti.refresh_access_token", return_value=token) as refresh,
        ):
            response = self.client.get("/auth")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.location, "/")
        get.assert_called_once()
        refresh.assert_called_once()
        with lti.app.app_context():
            user = lti.Users.query.filter_by(user_id=42).one()
            self.assertEqual(
                (user.api_key, user.refresh_key, user.expires_in),
                ("new-access", "rotated-refresh", 2500),
            )
        with self.client.session_transaction() as state:
            self.assertEqual(state["expires_in"], 2500)

    def test_oauth_callback_creates_and_updates_user(self):
        self.prepare_database()
        self.staff_session()
        for access_token in ("first-access", "second-access"):
            with self.subTest(access_token=access_token):
                token_response = MagicMock()
                token_response.json.return_value = {
                    "access_token": access_token,
                    "refresh_token": "new-refresh",
                    "expires_in": 300,
                }
                with (
                    patch("lti.requests.post", return_value=token_response) as post,
                    patch("lti.time", new=TEST_CLOCK),
                ):
                    response = self.client.get("/oauthlogin?code=auth-code")
                self.assertEqual(response.location, "/")
                self.assertEqual(post.call_args.kwargs["data"]["code"], "auth-code")
                with lti.app.app_context():
                    user = lti.Users.query.filter_by(user_id=42).one()
                    self.assertEqual(user.api_key, access_token)
                    self.assertEqual(user.refresh_key, "new-refresh")
                    self.assertEqual(user.expires_in, 1300)
                    self.assertEqual(lti.Users.query.count(), 1)

    def test_oauth_callback_handles_database_commit_failure(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        token_response = MagicMock()
        token_response.json.return_value = {
            "access_token": "new-access",
            "refresh_token": "new-refresh",
            "expires_in": 300,
        }

        for user_id, expected_log in (
            (42, "Error in updating user's expiration time in the db"),
            (43, "Error in adding user to db"),
        ):
            with self.subTest(user_id=user_id):
                with self.client.session_transaction() as state:
                    state["canvas_user_id"] = str(user_id)
                with (
                    patch("lti.requests.post", return_value=token_response),
                    patch("lti.time", new=TEST_CLOCK),
                    patch.object(
                        lti.db.session, "commit", side_effect=RuntimeError("db down")
                    ) as commit,
                    self.assertLogs(lti.app.logger, level="ERROR") as logs,
                ):
                    response = self.client.get("/oauthlogin?code=auth-code")

                commit.assert_called_once()
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"Authentication error", response.data)
                self.assertIn(expected_log, logs.records[0].getMessage())
                self.assertIsInstance(logs.records[0].exc_info[1], RuntimeError)
                with lti.app.app_context():
                    user = lti.Users.query.filter_by(user_id=user_id).first()
                    if user_id == 42:
                        self.assertEqual(
                            (user.api_key, user.refresh_key, user.expires_in),
                            ("old-access", "old-refresh", 2000),
                        )
                    else:
                        self.assertIsNone(user)

    def test_oauth_callback_rejects_missing_code_and_bad_response(self):
        self.staff_session()
        with (
            patch("lti.requests.post") as post,
            self.assertLogs(lti.app.logger, level="WARNING"),
        ):
            response = self.client.get("/oauthlogin")
        self.assertIn(b"Authentication error", response.data)
        post.assert_not_called()

        token_response = MagicMock()
        token_response.raise_for_status.side_effect = HTTPError("rejected")
        with (
            patch("lti.requests.post", return_value=token_response),
            self.assertLogs(lti.app.logger, level="ERROR"),
        ):
            response = self.client.get("/oauthlogin?code=bad")
        self.assertIn(b"Authentication error", response.data)

    def test_oauth_callback_rejects_incomplete_response(self):
        self.staff_session()
        token_response = MagicMock(url="https://canvas.example/token", headers={})
        for body in ({}, {"access_token": "new", "refresh_token": "refresh"}):
            with self.subTest(body=body):
                token_response.json.return_value = body
                with (
                    patch("lti.requests.post", return_value=token_response),
                    self.assertLogs(lti.app.logger, level="WARNING"),
                ):
                    response = self.client.get("/oauthlogin?code=auth-code")
                self.assertIn(b"Authentication error", response.data)

    def test_status_reports_failed_checks(self):
        with (
            patch("lti.requests.get", side_effect=OSError("offline")) as get,
            patch.object(lti.db.session, "query", side_effect=RuntimeError("db down")),
            self.assertLogs(lti.app.logger, level="ERROR") as logs,
        ):
            response = self.client.get("/status")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json["healthy"])
        self.assertEqual(
            response.json["checks"],
            {"index": False, "xml": False, "db": False, "dev_key": False},
        )
        self.assertEqual(get.call_count, 3)
        self.assertEqual(len(logs.records), 4)

    def test_refresh_rejects_missing_fields_and_preserves_unrotated_token(self):
        user = SimpleNamespace(refresh_key="old-refresh", expires_in=1, user_id=42)
        token_response = MagicMock(url="https://canvas.example/token", status_code=200)
        with (
            lti.app.test_request_context(),
            patch("lti.requests.post", return_value=token_response),
            patch("lti.time", new=TEST_CLOCK),
            patch.object(lti.db.session, "commit") as commit,
        ):
            for body in ({}, {"access_token": "new"}):
                with (
                    self.subTest(body=body),
                    self.assertLogs(lti.app.logger, level="WARNING"),
                ):
                    token_response.json.return_value = body
                    result = lti.refresh_access_token(user)
                    self.assertEqual(
                        result,
                        {
                            "access_token": None,
                            "expiration_date": None,
                            "refresh_token": None,
                        },
                    )
            commit.assert_not_called()
            token_response.json.return_value = {
                "access_token": "new",
                "expires_in": 300,
            }
            result = lti.refresh_access_token(user)
        self.assertEqual(
            result,
            {"access_token": "new", "expiration_date": 1300, "refresh_token": None},
        )
        self.assertEqual(user.refresh_key, "old-refresh")
        self.assertEqual(user.expires_in, 1300)
        commit.assert_called_once()

    def test_refresh_returns_failure_when_database_commit_fails(self):
        user = SimpleNamespace(refresh_key="old-refresh", expires_in=1, user_id=42)
        token_response = MagicMock()
        token_response.json.return_value = {"access_token": "new", "expires_in": 300}
        with (
            lti.app.test_request_context(),
            patch("lti.requests.post", return_value=token_response),
            patch("lti.time", new=TEST_CLOCK),
            patch.object(lti.db.session, "commit", side_effect=RuntimeError("db down")),
            self.assertLogs(lti.app.logger, level="ERROR"),
        ):
            result = lti.refresh_access_token(user)
        self.assertEqual(
            result,
            {"access_token": None, "expiration_date": None, "refresh_token": None},
        )

    def test_index_reports_missing_api_key(self):
        self.prepare_database()
        self.add_user(api_key=None)
        self.staff_session()
        with (
            patch("lti.time", new=TEST_CLOCK),
            patch("lti.requests.get") as get,
            self.assertLogs(lti.app.logger, level="ERROR"),
        ):
            response = self.client.get("/")
        self.assertIn(b"missing API key", response.data)
        get.assert_not_called()

    def test_index_handles_profile_errors_and_expired_tokens(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        profile = MagicMock(url="https://canvas.example/profile")
        for status, headers, expected in (
            (200, {"WWW-Authenticate": "Bearer"}, "/auth"),
            (401, {}, None),
            (404, {}, "/auth"),
        ):
            with self.subTest(status=status):
                profile.status_code = status
                profile.headers = headers
                with (
                    patch("lti.time", new=TEST_CLOCK),
                    patch("lti.requests.get", return_value=profile),
                    self.assertLogs(lti.app.logger, level="INFO"),
                ):
                    response = self.client.get("/")
                if expected:
                    self.assertEqual(response.location, expected)
                else:
                    self.assertIn(b"not enrolled", response.data)
        with (
            patch("lti.time", new=SimpleNamespace(time=lambda: 3000)),
            patch("lti.requests.get") as get,
        ):
            response = self.client.get("/")
        self.assertEqual(response.location, "/auth")
        get.assert_not_called()

    def test_index_renders_tools_and_handles_filter_errors(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        profile = MagicMock(status_code=200, headers={})
        tools = {"Teaching": []}
        with (
            patch("lti.time", new=TEST_CLOCK),
            patch("lti.requests.get", return_value=profile),
            patch(
                "lti.filter_tool_list", return_value=(tools, ["Teaching"])
            ) as filtering,
            patch("lti.render_template", return_value="rendered") as render,
        ):
            response = self.client.get("/")
        self.assertEqual(response.get_data(as_text=True), "rendered")
        filtering.assert_called_once_with("123", "old-access")
        render.assert_called_once_with(
            "main_template.html",
            tools_by_category=tools,
            category_order=["Teaching"],
            course="123",
        )
        for error, expected in (
            (lti.CanvasException("offline"), b"connect to Canvas"),
            (ValueError("bad whitelist"), b"whitelist.json"),
        ):
            with (
                self.subTest(error=error),
                patch("lti.time", new=TEST_CLOCK),
                patch("lti.requests.get", return_value=profile),
                patch("lti.filter_tool_list", side_effect=error),
                self.assertLogs(lti.app.logger, level="ERROR"),
            ):
                response = self.client.get("/")
                self.assertIn(expected, response.data)

    def test_sessionless_url_reports_canvas_errors(self):
        self.prepare_database()
        self.add_user()
        self.staff_session()
        response_from_canvas = MagicMock(status_code=500, url="https://canvas.example")
        for course_nav in ("True", "False"):
            with (
                self.subTest(course_nav=course_nav),
                patch("lti.requests.get", return_value=response_from_canvas) as get,
                self.assertLogs(lti.app.logger, level="ERROR"),
            ):
                response = self.client.get(f"/get_sessionless_url/99/{course_nav}")
                self.assertIn(b"Error in a response from Canvas", response.data)
                self.assertEqual(
                    get.call_args.kwargs["headers"],
                    {"Authorization": "Bearer old-access"},
                )
                self.assertEqual(
                    "launch_type=course_navigation" in get.call_args.args[0],
                    course_nav == "True",
                )
