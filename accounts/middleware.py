"""
Middleware that redirects authenticated users who haven't completed onboarding
to the onboarding page, and unauthenticated users to login.

Exempted paths: anything under /accounts/ and /admin/.
"""
from django.shortcuts import redirect
from django.conf import settings


EXEMPT_PREFIXES = (
    '/accounts/',
    '/admin/',
)


class OnboardingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path_info

        # Skip middleware for exempt paths
        if any(path.startswith(prefix) for prefix in EXEMPT_PREFIXES):
            return self.get_response(request)

        # Unauthenticated users → login
        if not request.user.is_authenticated:
            return redirect(f"{settings.LOGIN_URL}?next={path}")

        # Authenticated but not onboarded → onboarding
        org = request.user.organization
        if not (org and org.onboarding_complete):
            if path != '/accounts/onboarding/':
                return redirect('/accounts/onboarding/')

        return self.get_response(request)
