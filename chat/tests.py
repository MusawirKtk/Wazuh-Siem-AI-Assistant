from django.test import TestCase, Client
from django.urls import reverse
from .models import ChatMessage
import json


class ChatViewsTestCase(TestCase):
    """Test cases for chat views"""
    
    def setUp(self):
        self.client = Client()
    
    def test_index_view(self):
        """Test that index view renders correctly"""
        response = self.client.get(reverse('chat:index'))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'chat/index.html')
    
    def test_send_message_empty(self):
        """Test sending empty message returns error"""
        response = self.client.post(
            reverse('chat:send_message'),
            data=json.dumps({'message': ''}),
            content_type='application/json'
        )
        self.assertEqual(response.status_code, 400)
    
    def test_chat_message_model(self):
        """Test ChatMessage model creation"""
        message = ChatMessage.objects.create(
            message_type='user',
            text='Test message',
            session_id='test-session'
        )
        self.assertEqual(message.message_type, 'user')
        self.assertEqual(message.text, 'Test message')
        self.assertEqual(str(message), 'user: Test message...')

