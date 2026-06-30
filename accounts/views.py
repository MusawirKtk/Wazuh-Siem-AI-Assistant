import json
import requests
from django.shortcuts import render, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import JsonResponse
from django.views.decorators.http import require_POST
from django.views.decorators.csrf import csrf_exempt

from .models import Organization


# ── Onboarding ────────────────────────────────────────────────────────────────

@login_required
def onboarding(request):
    """
    Multi-section form where users enter their Wazuh + OpenRouter credentials.
    Redirects to '/' once onboarding_complete is True.
    """
    user = request.user
    org = user.organization

    # Already onboarded — go to app
    if org and org.onboarding_complete:
        return redirect('/')

    if request.method == 'POST':
        data = request.POST

        org_name = data.get('org_name', '').strip() or (user.email.split('@')[0] if user.email else 'My Organization')

        if org is None:
            org = Organization(name=org_name)
        else:
            org.name = org_name

        # Wazuh Manager
        org.wazuh_manager_url       = data.get('wazuh_manager_url', '').strip()
        org.wazuh_manager_username  = data.get('wazuh_manager_username', '').strip()
        if data.get('wazuh_manager_password'):
            org.wazuh_manager_password = data.get('wazuh_manager_password', '').strip()

        # Wazuh Indexer
        org.wazuh_indexer_url       = data.get('wazuh_indexer_url', '').strip()
        org.wazuh_indexer_username  = data.get('wazuh_indexer_username', '').strip()
        if data.get('wazuh_indexer_password'):
            org.wazuh_indexer_password = data.get('wazuh_indexer_password', '').strip()

        org.wazuh_verify_ssl    = data.get('wazuh_verify_ssl') == 'on'
        org.wazuh_index_pattern = data.get('wazuh_index_pattern', 'wazuh-alerts-*').strip() or 'wazuh-alerts-*'

        # OpenRouter
        if data.get('openrouter_api_key'):
            org.openrouter_api_key = data.get('openrouter_api_key', '').strip()
        org.openrouter_model = data.get('openrouter_model', 'openai/gpt-3.5-turbo').strip() or 'openai/gpt-3.5-turbo'

        org.onboarding_complete = True
        org.save()

        user.organization = org
        user.save(update_fields=['organization'])

        messages.success(request, 'Setup complete! Your credentials have been saved.')
        return redirect('/')

    # Prepopulate form if org exists
    ctx = {'org': org}
    return render(request, 'accounts/onboarding.html', ctx)


@login_required
def settings_view(request):
    """Allow users to update their org credentials after onboarding."""
    user = request.user
    org = user.organization

    if request.method == 'POST':
        data = request.POST

        if org is None:
            org = Organization(name=data.get('org_name', 'My Organization').strip())

        org.name = data.get('org_name', org.name).strip()

        org.wazuh_manager_url      = data.get('wazuh_manager_url', '').strip()
        org.wazuh_manager_username = data.get('wazuh_manager_username', '').strip()
        if data.get('wazuh_manager_password'):
            org.wazuh_manager_password = data.get('wazuh_manager_password', '').strip()

        org.wazuh_indexer_url      = data.get('wazuh_indexer_url', '').strip()
        org.wazuh_indexer_username = data.get('wazuh_indexer_username', '').strip()
        if data.get('wazuh_indexer_password'):
            org.wazuh_indexer_password = data.get('wazuh_indexer_password', '').strip()

        org.wazuh_verify_ssl    = data.get('wazuh_verify_ssl') == 'on'
        org.wazuh_index_pattern = data.get('wazuh_index_pattern', 'wazuh-alerts-*').strip() or 'wazuh-alerts-*'

        if data.get('openrouter_api_key'):
            org.openrouter_api_key = data.get('openrouter_api_key', '').strip()
        org.openrouter_model = data.get('openrouter_model', 'openai/gpt-3.5-turbo').strip() or 'openai/gpt-3.5-turbo'

        org.onboarding_complete = True
        org.save()

        user.organization = org
        user.save(update_fields=['organization'])

        messages.success(request, 'Settings saved successfully.')
        return redirect('accounts:settings')

    return render(request, 'accounts/settings.html', {'org': org})


# ── Test Connection (AJAX) ────────────────────────────────────────────────────

@login_required
@require_POST
def test_connection(request):
    """
    Accepts JSON with Wazuh + OpenRouter credentials and tests them without
    saving.  Returns JSON: {wazuh: {ok, message}, openrouter: {ok, message}}.
    """
    try:
        body = json.loads(request.body)
    except (json.JSONDecodeError, ValueError):
        return JsonResponse({'error': 'Invalid JSON'}, status=400)

    results = {}

    # ── Test Wazuh Manager ────────────────────────────────────────────────────
    wazuh_manager_url      = body.get('wazuh_manager_url', '').strip()
    wazuh_manager_username = body.get('wazuh_manager_username', '').strip()
    wazuh_manager_password = body.get('wazuh_manager_password', '').strip()
    verify_ssl             = body.get('wazuh_verify_ssl', False)

    if wazuh_manager_url and wazuh_manager_username and wazuh_manager_password:
        try:
            from chat.wazuh_api_service import WazuhAPIService
            svc = WazuhAPIService(
                manager_url=wazuh_manager_url,
                manager_username=wazuh_manager_username,
                manager_password=wazuh_manager_password,
                verify_ssl=verify_ssl,
            )
            result = svc.test_connection()
            ok  = result.get('success', False)
            msg = result.get('message', result.get('error', 'Unknown response'))
            results['wazuh_manager'] = {'ok': ok, 'message': msg}
        except Exception as exc:
            results['wazuh_manager'] = {'ok': False, 'message': str(exc)}
    else:
        results['wazuh_manager'] = {'ok': None, 'message': 'No credentials provided'}

    # ── Test Wazuh Indexer ────────────────────────────────────────────────────
    wazuh_indexer_url      = body.get('wazuh_indexer_url', '').strip()
    wazuh_indexer_username = body.get('wazuh_indexer_username', '').strip()
    wazuh_indexer_password = body.get('wazuh_indexer_password', '').strip()
    index_pattern          = body.get('wazuh_index_pattern', 'wazuh-alerts-*').strip() or 'wazuh-alerts-*'

    if wazuh_indexer_url and wazuh_indexer_username and wazuh_indexer_password:
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            resp = requests.get(
                wazuh_indexer_url,
                auth=(wazuh_indexer_username, wazuh_indexer_password),
                verify=verify_ssl,
                timeout=10,
            )
            if resp.status_code == 200:
                results['wazuh_indexer'] = {'ok': True, 'message': 'Connected to Wazuh Indexer successfully'}
            elif resp.status_code == 401:
                results['wazuh_indexer'] = {'ok': False, 'message': 'Invalid indexer credentials (401 Unauthorized)'}
            else:
                results['wazuh_indexer'] = {'ok': False, 'message': f'Indexer responded with HTTP {resp.status_code}'}
        except requests.exceptions.ConnectionError:
            results['wazuh_indexer'] = {'ok': False, 'message': 'Cannot connect to Wazuh Indexer — check URL and network'}
        except Exception as exc:
            results['wazuh_indexer'] = {'ok': False, 'message': str(exc)}
    else:
        results['wazuh_indexer'] = {'ok': None, 'message': 'No credentials provided'}

    # ── Test OpenRouter ───────────────────────────────────────────────────────
    openrouter_api_key = body.get('openrouter_api_key', '').strip()
    openrouter_model   = body.get('openrouter_model', 'openai/gpt-3.5-turbo').strip() or 'openai/gpt-3.5-turbo'

    if openrouter_api_key:
        try:
            resp = requests.post(
                'https://openrouter.ai/api/v1/chat/completions',
                headers={
                    'Authorization': f'Bearer {openrouter_api_key}',
                    'Content-Type': 'application/json',
                },
                json={
                    'model': openrouter_model,
                    'messages': [{'role': 'user', 'content': 'ping'}],
                    'max_tokens': 1,
                },
                timeout=15,
            )
            if resp.status_code == 200:
                results['openrouter'] = {'ok': True, 'message': 'OpenRouter API key is valid'}
            elif resp.status_code == 401:
                results['openrouter'] = {'ok': False, 'message': 'Invalid OpenRouter API key (401 Unauthorized)'}
            elif resp.status_code == 402:
                results['openrouter'] = {'ok': False, 'message': 'OpenRouter account has no credits (402)'}
            else:
                try:
                    err = resp.json().get('error', {}).get('message', f'HTTP {resp.status_code}')
                except Exception:
                    err = f'HTTP {resp.status_code}'
                results['openrouter'] = {'ok': False, 'message': err}
        except Exception as exc:
            results['openrouter'] = {'ok': False, 'message': str(exc)}
    else:
        results['openrouter'] = {'ok': None, 'message': 'No API key provided'}

    return JsonResponse(results)
