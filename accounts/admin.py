from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin
from .models import User, Organization


@admin.register(Organization)
class OrganizationAdmin(admin.ModelAdmin):
    list_display = ['name', 'wazuh_manager_url', 'wazuh_indexer_url', 'last_sync_status', 'onboarding_complete', 'created_at']
    list_filter  = ['last_sync_status', 'onboarding_complete']
    search_fields = ['name']
    readonly_fields = ['last_sync_at', 'last_sync_status', 'last_sync_error', 'created_at']

    fieldsets = (
        (None, {'fields': ('name', 'onboarding_complete', 'created_at')}),
        ('Wazuh Manager', {'fields': ('wazuh_manager_url', '_wazuh_manager_username', '_wazuh_manager_password')}),
        ('Wazuh Indexer', {'fields': ('wazuh_indexer_url', '_wazuh_indexer_username', '_wazuh_indexer_password', 'wazuh_verify_ssl', 'wazuh_index_pattern')}),
        ('OpenRouter', {'fields': ('_openrouter_api_key', 'openrouter_model')}),
        ('Sync Health', {'fields': ('last_sync_at', 'last_sync_status', 'last_sync_error')}),
    )


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    list_display  = ['username', 'email', 'organization', 'is_staff', 'date_joined']
    list_filter   = ['is_staff', 'is_superuser', 'organization']
    search_fields = ['username', 'email']

    fieldsets = BaseUserAdmin.fieldsets + (
        ('Organization', {'fields': ('organization',)}),
    )
    add_fieldsets = BaseUserAdmin.add_fieldsets + (
        ('Organization', {'fields': ('organization',)}),
    )
