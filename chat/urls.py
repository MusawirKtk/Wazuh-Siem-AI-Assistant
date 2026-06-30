from django.urls import path
from . import views

app_name = 'chat'

urlpatterns = [
    # Pages
    path('', views.index, name='index'),
    path('alerts/', views.alerts_list, name='alerts_list'),

    # Chat API
    path('api/send-message/', views.send_message, name='send_message'),
    path('api/chat-history/', views.get_chat_history, name='chat_history'),
    path('api/check-config/', views.check_api_config, name='check_config'),

    # Conversation management
    path('api/conversations/', views.list_conversations, name='list_conversations'),
    path('api/conversations/<str:conversation_id>/', views.load_conversation, name='load_conversation'),
    path('api/conversations/<str:conversation_id>/delete/', views.delete_conversation, name='delete_conversation'),

    # Wazuh Alert endpoints
    path('api/alerts/', views.get_alerts, name='get_alerts'),
    path('api/alerts/stats/', views.get_alert_stats, name='get_alert_stats'),
    path('api/alerts/semantic-search/', views.semantic_search_alerts, name='semantic_search_alerts'),
    path('api/alerts/<int:alert_id>/', views.get_alert_detail, name='get_alert_detail'),
    path('api/alerts/<int:alert_id>/analyze/', views.analyze_alert, name='analyze_alert'),
]
