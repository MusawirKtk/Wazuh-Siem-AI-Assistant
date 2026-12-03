from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.conf import settings
from django.core.paginator import Paginator
from django.db.models import Q, Count
from django.utils import timezone
import json
import uuid

from .langchain_service import get_langchain_service
from .security import wrap_untrusted
from .models import ChatMessage, WazuhAlert


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _get_or_create_session(request):
    """Ensure a Django session exists and return its key."""
    if not request.session.session_key:
        request.session.create()
    return request.session.session_key


def _load_history_from_db(session_id, conversation_id):
    """
    Load the full conversation history for a session+conversation pair
    from the database. Returns a list of dicts compatible with LangChain
    conversation_history format: [{type, text, timestamp}].
    """
    messages = ChatMessage.objects.filter(
        session_id=session_id,
        conversation_id=conversation_id,
    ).order_by('timestamp')

    return [
        {
            'type': msg.message_type,
            'text': msg.text,
            'timestamp': msg.timestamp.isoformat(),
        }
        for msg in messages
    ]


# ─────────────────────────────────────────────────────────────────────────────
# Page views
# ─────────────────────────────────────────────────────────────────────────────

def index(request):
    """Render the main chat interface."""
    return render(request, 'chat/index.html')


def alerts_list(request):
    """Render the alerts list page with filtering and pagination."""
    severity    = request.GET.get('severity', '')
    agent       = request.GET.get('agent', '')
    search      = request.GET.get('search', '')
    page_number = request.GET.get('page', 1)

    alerts = WazuhAlert.objects.all().order_by('-timestamp')

    if severity:
        alerts = alerts.filter(severity=severity)
    if agent:
        alerts = alerts.filter(agent_name__icontains=agent)
    if search:
        alerts = alerts.filter(
            Q(rule_description__icontains=search) |
            Q(alert_id__icontains=search) |
            Q(rule_id__icontains=search) |
            Q(mitre_tactic__icontains=search) |
            Q(full_log__icontains=search)
        )

    total_count    = WazuhAlert.objects.count()
    severity_stats = WazuhAlert.objects.values('severity').annotate(count=Count('id')).order_by('-count')
    paginator      = Paginator(alerts, 15)
    page_obj       = paginator.get_page(page_number)
    unique_agents = (
        WazuhAlert.objects
        .values('agent_name')
        .distinct()
        .order_by('agent_name')
        .values_list('agent_name', flat=True)
    )

    return render(request, 'chat/alerts.html', {
        'alerts':           page_obj,
        'total_count':      total_count,
        'severity_stats':   severity_stats,
        'unique_agents':    unique_agents,
        'current_severity': severity,
        'current_agent':    agent,
        'current_search':   search,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Conversation management API
# ─────────────────────────────────────────────────────────────────────────────

@require_http_methods(["GET"])
def list_conversations(request):
    """
    Return all conversations for the current session, ordered by most-recent.
    Each entry has: conversation_id, title (first user message), last_active,
    message_count.
    """
    session_id = _get_or_create_session(request)

    # Get the first user message of every conversation in this session
    from django.db.models import Min, Max
    conversations = (
        ChatMessage.objects
        .filter(session_id=session_id, conversation_id__isnull=False)
        .values('conversation_id')
        .annotate(
            first_ts=Min('timestamp'),
            last_ts=Max('timestamp'),
            count=Count('id'),
        )
        .order_by('-last_ts')
    )

    result = []
    for conv in conversations:
        # Get title = text of the first user message in this conversation
        first_user_msg = (
            ChatMessage.objects
            .filter(
                session_id=session_id,
                conversation_id=conv['conversation_id'],
                message_type='user',
            )
            .order_by('timestamp')
            .first()
        )
        title = (first_user_msg.text[:60] if first_user_msg else 'New Conversation')

        result.append({
            'conversation_id': conv['conversation_id'],
            'title':           title,
            'last_active':     conv['last_ts'].isoformat(),
            'first_ts':        conv['first_ts'].isoformat(),
            'message_count':   conv['count'],
        })

    return JsonResponse({'success': True, 'conversations': result})


@require_http_methods(["GET"])
def load_conversation(request, conversation_id):
    """Load all messages in a specific conversation."""
    session_id = _get_or_create_session(request)

    messages = ChatMessage.objects.filter(
        session_id=session_id,
        conversation_id=conversation_id,
    ).order_by('timestamp')

    message_list = [
        {
            'id':        msg.id,
            'type':      msg.message_type,
            'text':      msg.text,
            'timestamp': msg.timestamp.isoformat(),
        }
        for msg in messages
    ]

    return JsonResponse({'success': True, 'messages': message_list})


@csrf_exempt
@require_http_methods(["POST"])
def delete_conversation(request, conversation_id):
    """Delete all messages in a specific conversation."""
    session_id = _get_or_create_session(request)

    deleted, _ = ChatMessage.objects.filter(
        session_id=session_id,
        conversation_id=conversation_id,
    ).delete()

    return JsonResponse({'success': True, 'deleted': deleted})


# ─────────────────────────────────────────────────────────────────────────────
# Chat API
# ─────────────────────────────────────────────────────────────────────────────

@csrf_exempt
@require_http_methods(["POST"])
def send_message(request):
    """
    Handle a chat message.

    Expected JSON body:
      message         – The user's text
      conversation_id – Client-generated conversation slug (8–32 hex chars).
                        The frontend creates this once per conversation and
                        sends it with every message.

    The full conversation history is loaded from the DB — the frontend does
    NOT need to send it.
    """
    try:
        data            = json.loads(request.body)
        user_message    = data.get('message', '').strip()
        conversation_id = data.get('conversation_id', '').strip()

        if not user_message:
            return JsonResponse({'error': 'Message cannot be empty'}, status=400)

        if not conversation_id:
            conversation_id = uuid.uuid4().hex[:16]

        session_id = _get_or_create_session(request)

        # Persist user message
        ChatMessage.objects.create(
            message_type='user',
            text=user_message,
            session_id=session_id,
            conversation_id=conversation_id,
        )

        # Load the FULL history from DB (fixes the memory problem)
        conversation_history = _load_history_from_db(session_id, conversation_id)

        # Get AI response
        try:
            langchain_service = get_langchain_service()
            ai_response = langchain_service.chat(
                user_message=user_message,
                conversation_history=conversation_history,
                session_id=session_id,
            )

            # Persist assistant response
            ChatMessage.objects.create(
                message_type='assistant',
                text=ai_response,
                session_id=session_id,
                conversation_id=conversation_id,
            )

            return JsonResponse({
                'response':        ai_response,
                'conversation_id': conversation_id,
                'success':         True,
            })

        except Exception as e:
            error_message = str(e)
            if '402' in error_message or 'credits' in error_message.lower():
                user_friendly = (
                    "OpenRouter API credits exhausted. Please:\n"
                    "1. Visit https://openrouter.ai/settings/credits\n"
                    "2. Add credits to your account\n"
                    "3. Or lower OPENROUTER_MAX_TOKENS in your .env (default 2048)\n\n"
                    f"Technical details: {error_message}"
                )
            else:
                user_friendly = f"LangChain error: {error_message}"

            return JsonResponse({'error': user_friendly, 'success': False}, status=500)

    except json.JSONDecodeError:
        return JsonResponse({'error': 'Invalid JSON data'}, status=400)
    except Exception as e:
        return JsonResponse({'error': f'Server error: {str(e)}'}, status=500)


@require_http_methods(["GET"])
def get_chat_history(request):
    """
    Get chat history for the current session.
    Optional query param: conversation_id — if omitted returns the most recent
    conversation.
    """
    try:
        session_id      = _get_or_create_session(request)
        conversation_id = request.GET.get('conversation_id', '').strip()

        if not conversation_id:
            # Return the most recent conversation's messages
            last = (
                ChatMessage.objects
                .filter(session_id=session_id, conversation_id__isnull=False)
                .order_by('-timestamp')
                .first()
            )
            if last:
                conversation_id = last.conversation_id
            else:
                return JsonResponse({'messages': [], 'conversation_id': '', 'success': True})

        messages = ChatMessage.objects.filter(
            session_id=session_id,
            conversation_id=conversation_id,
        ).order_by('timestamp')

        message_list = [
            {
                'id':        msg.id,
                'type':      msg.message_type,
                'text':      msg.text,
                'timestamp': msg.timestamp.isoformat(),
            }
            for msg in messages
        ]

        return JsonResponse({
            'messages':        message_list,
            'conversation_id': conversation_id,
            'success':         True,
        })

    except Exception as e:
        return JsonResponse({'error': f'Server error: {str(e)}', 'success': False}, status=500)


# ─────────────────────────────────────────────────────────────────────────────
# Config / debug
# ─────────────────────────────────────────────────────────────────────────────

@require_http_methods(["GET"])
def check_api_config(request):
    api_key       = settings.OPENROUTER_API_KEY
    is_configured = bool(api_key and api_key != 'your-openrouter-api-key-here')
    return JsonResponse({
        'configured':      is_configured,
        'api_key_length':  len(api_key) if api_key else 0,
        'api_key_preview': api_key[:20] + '...' if is_configured else 'Not set',
        'debug':           settings.DEBUG,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Alert API
# ─────────────────────────────────────────────────────────────────────────────

@require_http_methods(["GET"])
def get_alerts(request):
    """Get Wazuh alerts with filtering and pagination."""
    try:
        page      = int(request.GET.get('page', 1))
        page_size = min(int(request.GET.get('page_size', 50)), 100)
        severity  = request.GET.get('severity')
        agent_name= request.GET.get('agent')
        rule_id   = request.GET.get('rule_id')
        search    = request.GET.get('search')
        min_level = request.GET.get('min_level')

        queryset = WazuhAlert.objects.all()
        if severity:
            queryset = queryset.filter(severity=severity.upper())
        if agent_name:
            queryset = queryset.filter(agent_name__icontains=agent_name)
        if rule_id:
            queryset = queryset.filter(rule_id=rule_id)
        if min_level:
            queryset = queryset.filter(rule_level__gte=int(min_level))
        if search:
            queryset = queryset.filter(
                Q(rule_description__icontains=search) |
                Q(full_log__icontains=search) |
                Q(agent_name__icontains=search)
            )

        paginator = Paginator(queryset, page_size)
        page_obj  = paginator.get_page(page)

        alerts = [
            {
                'id':              alert.id,
                'alert_id':        alert.alert_id,
                'timestamp':       alert.timestamp.isoformat(),
                'rule_id':         alert.rule_id,
                'rule_level':      alert.rule_level,
                'rule_description':alert.rule_description,
                'severity':        alert.severity,
                'agent_name':      alert.agent_name,
                'agent_ip':        alert.agent_ip,
                'mitre_id':        alert.mitre_id,
                'mitre_tactic':    alert.mitre_tactic,
                'mitre_technique': alert.mitre_technique,
                'location':        alert.location,
            }
            for alert in page_obj
        ]

        return JsonResponse({
            'success': True,
            'alerts':  alerts,
            'pagination': {
                'page':         page,
                'page_size':    page_size,
                'total_pages':  paginator.num_pages,
                'total_count':  paginator.count,
                'has_next':     page_obj.has_next(),
                'has_previous': page_obj.has_previous(),
            },
        })

    except Exception as e:
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@require_http_methods(["GET"])
def get_alert_detail(request, alert_id):
    """Get detailed information about a specific alert."""
    try:
        alert = WazuhAlert.objects.get(id=alert_id)
        return JsonResponse({
            'success': True,
            'alert': {
                'id':               alert.id,
                'alert_id':         alert.alert_id,
                'timestamp':        alert.timestamp.isoformat(),
                'rule_id':          alert.rule_id,
                'rule_level':       alert.rule_level,
                'rule_description': alert.rule_description,
                'rule_groups':      alert.rule_groups,
                'severity':         alert.severity,
                'agent_id':         alert.agent_id,
                'agent_name':       alert.agent_name,
                'agent_ip':         alert.agent_ip,
                'mitre_id':         alert.mitre_id,
                'mitre_tactic':     alert.mitre_tactic,
                'mitre_technique':  alert.mitre_technique,
                'pci_dss':          alert.pci_dss,
                'gdpr':             alert.gdpr,
                'hipaa':            alert.hipaa,
                'nist_800_53':      alert.nist_800_53,
                'full_log':         alert.full_log,
                'decoder_name':     alert.decoder_name,
                'location':         alert.location,
                'win_event_id':     alert.win_event_id,
                'win_provider_name':alert.win_provider_name,
                'raw_data':         alert.raw_data,
                'imported_at':      alert.imported_at.isoformat(),
            },
        })
    except WazuhAlert.DoesNotExist:
        return JsonResponse({'success': False, 'error': 'Alert not found'}, status=404)
    except Exception as e:
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@require_http_methods(["GET"])
def get_alert_stats(request):
    """Get statistics about alerts."""
    try:
        total_alerts   = WazuhAlert.objects.count()
        severity_stats = WazuhAlert.objects.values('severity').annotate(count=Count('id')).order_by('-count')
        top_agents     = WazuhAlert.objects.values('agent_name').annotate(count=Count('id')).order_by('-count')[:10]
        top_rules      = WazuhAlert.objects.values('rule_id', 'rule_description').annotate(count=Count('id')).order_by('-count')[:10]
        mitre_tactics  = (
            WazuhAlert.objects
            .exclude(mitre_tactic__isnull=True)
            .values('mitre_tactic')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )
        return JsonResponse({
            'success': True,
            'stats': {
                'total_alerts':        total_alerts,
                'severity_distribution':list(severity_stats),
                'top_agents':          list(top_agents),
                'top_rules':           list(top_rules),
                'mitre_tactics':       list(mitre_tactics),
            },
        })
    except Exception as e:
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@csrf_exempt
@require_http_methods(["POST"])
def analyze_alert(request, alert_id):
    """Use AI to analyze a specific alert."""
    try:
        alert = WazuhAlert.objects.get(id=alert_id)

        alert_block = wrap_untrusted(
            f"Alert ID: {alert.alert_id}\n"
            f"Timestamp: {alert.timestamp}\n"
            f"Severity: {alert.severity} (Level {alert.rule_level})\n"
            f"Rule: {alert.rule_id} - {alert.rule_description}\n"
            f"Agent: {alert.agent_name} ({alert.agent_ip or 'N/A'})\n\n"
            f"MITRE ATT&CK:\n"
            f"- Tactics:    {', '.join(alert.mitre_tactic) if alert.mitre_tactic else 'None'}\n"
            f"- Techniques: {', '.join(alert.mitre_technique) if alert.mitre_technique else 'None'}\n"
            f"- IDs:        {', '.join(alert.mitre_id) if alert.mitre_id else 'None'}\n\n"
            f"Full Log:\n{alert.full_log or 'No log data'}",
            source="wazuh_alert",
        )

        prompt = (
            "Analyze this security alert and provide detailed insights.\n\n"
            f"{alert_block}\n\n"
            "Please provide:\n"
            "1. Threat Assessment\n"
            "2. Potential Impact\n"
            "3. Recommended Actions\n"
            "4. Investigation Steps\n"
            "5. False Positive Likelihood (state the evidence; a process name alone is not evidence)"
        )

        langchain_service = get_langchain_service()
        analysis = langchain_service.chat(prompt, [], None)

        alert.analyzed = True
        alert.save()

        return JsonResponse({'success': True, 'analysis': analysis})

    except WazuhAlert.DoesNotExist:
        return JsonResponse({'success': False, 'error': 'Alert not found'}, status=404)
    except Exception as e:
        return JsonResponse({'success': False, 'error': str(e)}, status=500)


@require_http_methods(["POST"])
def semantic_search_alerts(request):
    """Semantic search for alerts using LangChain vector store."""
    try:
        data  = json.loads(request.body)
        query = data.get('query', '').strip()
        k     = min(int(data.get('k', 10)), 50)

        if not query:
            return JsonResponse({'error': 'Query cannot be empty'}, status=400)

        langchain_service = get_langchain_service()
        results = langchain_service.semantic_search_alerts(query, k=k)

        return JsonResponse({'success': True, 'results': results, 'count': len(results)})

    except Exception as e:
        return JsonResponse({'success': False, 'error': str(e)}, status=500)
