from django.contrib import admin
from .models import ChatMessage


@admin.register(ChatMessage)
class ChatMessageAdmin(admin.ModelAdmin):
    list_display = ['message_type', 'text_preview', 'timestamp', 'session_id']
    list_filter = ['message_type', 'timestamp']
    search_fields = ['text', 'session_id']
    
    def text_preview(self, obj):
        return obj.text[:100] + '...' if len(obj.text) > 100 else obj.text
    
    text_preview.short_description = 'Message Preview'

