"""Studio restarts only browser navigation; existing authentication gates still apply."""

import pytest
from django.contrib.auth import get_user_model
from django_otp import DEVICE_ID_SESSION_KEY
from django_otp.plugins.otp_totp.models import TOTPDevice
from openedx_two_factor.models import RecoverySetup

from .test_flow import cookies  # noqa: F401

pytestmark = pytest.mark.django_db


@pytest.fixture
def user():
    return get_user_model().objects.create_user("studio-user", is_staff=True)


@pytest.fixture
def device(user):
    return TOTPDevice.objects.create(user=user, name="default")


@pytest.fixture(autouse=True)
def studio(settings):
    settings.SOCIAL_AUTH_EDX_OAUTH2_KEY = "studio"
    settings.OPENEDX_2FA_LMS_URL = "https://lms.example"


@pytest.mark.parametrize("pending", [False, True])
@pytest.mark.parametrize("method", ["get", "post"])
def test_refresh_preserves_401_without_flushing_session(client, user, device, pending, method):
    client.force_login(user)
    if pending:
        session = client.session
        session[DEVICE_ID_SESSION_KEY] = device.persistent_id
        session.save()
        RecoverySetup.objects.create(user=user)
    response = getattr(client, method)("/login_refresh")
    assert response.status_code == 401
    assert client.session["_auth_user_id"] == str(user.pk)


@pytest.mark.parametrize("pending", [False, True])
def test_legacy_ajax_without_fetch_metadata_is_not_logged_out(client, user, device, pending):
    client.force_login(user)
    if pending:
        session = client.session
        session[DEVICE_ID_SESSION_KEY] = device.persistent_id
        session.save()
        RecoverySetup.objects.create(user=user)
    response = client.get("/dashboard", HTTP_X_REQUESTED_WITH="XMLHttpRequest")
    assert response.status_code == 403
    assert client.session["_auth_user_id"] == str(user.pk)


@pytest.mark.parametrize("invalidate", ["deleted", "unconfirmed", "different_user"])
def test_invalid_device_restarts_studio_login(client, user, device, invalidate):
    client.force_login(user)
    session = client.session
    session[DEVICE_ID_SESSION_KEY] = device.persistent_id
    session.save()
    if invalidate == "deleted":
        device.delete()
    elif invalidate == "unconfirmed":
        device.confirmed = False
        device.save()
    else:
        device.user = get_user_model().objects.create_user("someone-else")
        device.save()
    assert client.get("/dashboard").url == "/login/?next=%2Fdashboard"
    assert "_auth_user_id" not in client.session


@pytest.mark.parametrize("path", ["/2fa/", "/2fa/challenge/"])
def test_gate_paths_are_not_used_as_return_destinations(client, user, path):
    client.force_login(user)
    assert client.get(path).url == "/login/?next=%2F"


@pytest.mark.parametrize("exemption", ["disabled", "role"])
def test_disabled_or_exempt_users_are_not_logged_out(client, user, settings, exemption):
    if exemption == "disabled":
        settings.OPENEDX_2FA_ENABLED = False
    else:
        settings.OPENEDX_2FA_REQUIRED_ROLES = ["admin"]
    client.force_login(user)
    assert client.get("/dashboard").status_code == 200
    assert client.session["_auth_user_id"] == str(user.pk)


def test_invalid_authorization_header_never_logs_out_browser(client, user):
    client.force_login(user)
    assert client.get("/dashboard", HTTP_AUTHORIZATION="Bearer invalid").status_code == 403
    assert client.session["_auth_user_id"] == str(user.pk)


def test_unverified_lms_navigation_keeps_original_gate(client, user, settings):
    del settings.SOCIAL_AUTH_EDX_OAUTH2_KEY
    client.force_login(user)
    assert client.get("/dashboard").url == "https://lms.example/2fa/"
    assert client.session["_auth_user_id"] == str(user.pk)


@pytest.mark.parametrize(
    "path",
    [
        "/login/?next=https://attacker.example/",
        "/complete/edx-oauth2/?code=secret&state=secret",
        "/signin?next=//attacker.example/",
        "//attacker.example/path",
    ],
)
def test_restart_does_not_forward_auth_secrets_or_external_destinations(client, user, path):
    from django.test import RequestFactory
    from openedx_two_factor.middleware import RequireTwoFactorMiddleware

    request = RequestFactory().get("/")
    request.path = path.split("?")[0]
    request.META["QUERY_STRING"] = path.partition("?")[2]
    request.user = user
    request.session = client.session
    response = RequireTwoFactorMiddleware(lambda request: None).process_view(request, None, (), {})
    assert response.url == "/login/?next=%2F"


@pytest.mark.parametrize("path", ["/favicon.ico", "/api/mfe_config/v1/"])
def test_public_requests_do_not_flush_studio_session(client, user, path):
    client.force_login(user)
    assert client.get(path).status_code == 200
    assert client.session["_auth_user_id"] == str(user.pk)
