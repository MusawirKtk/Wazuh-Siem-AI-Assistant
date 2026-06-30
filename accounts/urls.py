from django.urls import path
from . import views

app_name = 'accounts'

urlpatterns = [
    path('onboarding/', views.onboarding,     name='onboarding'),
    path('settings/',   views.settings_view,  name='settings'),
    path('api/test-connection/', views.test_connection, name='test_connection'),
]
