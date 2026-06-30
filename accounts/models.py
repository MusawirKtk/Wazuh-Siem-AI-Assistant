from django.db import models
from django.contrib.auth.models import AbstractUser
from django.utils import timezone
from .encryption import encrypt, decrypt


class Organization(models.Model):
    """
    Represents a tenant (team / company).  All credential fields are stored
    encrypted at rest using Fernet symmetric encryption.
    """

    name = models.CharField(max_length=255)
    created_at = models.DateTimeField(default=timezone.now)

    # ── Wazuh Manager ────────────────────────────────────────────────────────
    wazuh_manager_url = models.CharField(
        max_length=500, blank=True,
        help_text="e.g. https://wazuh.host:55000",
    )
    _wazuh_manager_username = models.TextField(blank=True, db_column='wazuh_manager_username')
    _wazuh_manager_password = models.TextField(blank=True, db_column='wazuh_manager_password')

    # ── Wazuh Indexer ────────────────────────────────────────────────────────
    wazuh_indexer_url = models.CharField(
        max_length=500, blank=True,
        help_text="e.g. https://wazuh.indexer:9200",
    )
    _wazuh_indexer_username = models.TextField(blank=True, db_column='wazuh_indexer_username')
    _wazuh_indexer_password = models.TextField(blank=True, db_column='wazuh_indexer_password')

    wazuh_verify_ssl = models.BooleanField(default=False)
    wazuh_index_pattern = models.CharField(
        max_length=255, default='wazuh-alerts-*',
        help_text="Elasticsearch index pattern, e.g. wazuh-alerts-* or my-alerts-*",
    )

    # ── OpenRouter ───────────────────────────────────────────────────────────
    _openrouter_api_key = models.TextField(blank=True, db_column='openrouter_api_key')
    openrouter_model = models.CharField(
        max_length=255, default='openai/gpt-3.5-turbo',
    )

    # ── Sync health ──────────────────────────────────────────────────────────
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_sync_status = models.CharField(
        max_length=20,
        choices=[('ok', 'OK'), ('error', 'Error'), ('never', 'Never')],
        default='never',
    )
    last_sync_error = models.TextField(blank=True)

    # ── Onboarding ───────────────────────────────────────────────────────────
    onboarding_complete = models.BooleanField(default=False)

    class Meta:
        verbose_name = 'Organization'
        verbose_name_plural = 'Organizations'

    def __str__(self):
        return self.name

    # ── Encrypted property accessors ─────────────────────────────────────────

    @property
    def wazuh_manager_username(self):
        return decrypt(self._wazuh_manager_username)

    @wazuh_manager_username.setter
    def wazuh_manager_username(self, value):
        self._wazuh_manager_username = encrypt(value) if value else ''

    @property
    def wazuh_manager_password(self):
        return decrypt(self._wazuh_manager_password)

    @wazuh_manager_password.setter
    def wazuh_manager_password(self, value):
        self._wazuh_manager_password = encrypt(value) if value else ''

    @property
    def wazuh_indexer_username(self):
        return decrypt(self._wazuh_indexer_username)

    @wazuh_indexer_username.setter
    def wazuh_indexer_username(self, value):
        self._wazuh_indexer_username = encrypt(value) if value else ''

    @property
    def wazuh_indexer_password(self):
        return decrypt(self._wazuh_indexer_password)

    @wazuh_indexer_password.setter
    def wazuh_indexer_password(self, value):
        self._wazuh_indexer_password = encrypt(value) if value else ''

    @property
    def openrouter_api_key(self):
        return decrypt(self._openrouter_api_key)

    @openrouter_api_key.setter
    def openrouter_api_key(self, value):
        self._openrouter_api_key = encrypt(value) if value else ''

    def has_wazuh_credentials(self):
        return bool(
            self.wazuh_manager_url
            and self.wazuh_manager_username
            and self.wazuh_manager_password
            and self.wazuh_indexer_url
            and self.wazuh_indexer_username
            and self.wazuh_indexer_password
        )

    def has_openrouter_credentials(self):
        return bool(self.openrouter_api_key)


class User(AbstractUser):
    """
    Custom user model with a FK to Organization.
    All users in the same org share the same Wazuh + OpenRouter credentials.
    """
    organization = models.ForeignKey(
        Organization,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='members',
    )

    class Meta:
        verbose_name = 'User'
        verbose_name_plural = 'Users'

    def __str__(self):
        return self.email or self.username
