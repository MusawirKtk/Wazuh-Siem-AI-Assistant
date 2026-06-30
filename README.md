# SOC Analyst AI Assistant - Django Version

A Django-based Security Operations Center (SOC) Assistant powered by AI through OpenRouter API. This application helps security professionals with security alert analysis, threat intelligence, incident response guidance, and more.

## Features

- 🛡️ **Security Alert Analysis** - Analyze and assess security alerts
- 🔍 **Threat Intelligence** - Investigate potential threats and IOCs
- 📊 **Incident Response Guidance** - Get step-by-step incident response procedures
- 🔒 **Vulnerability Assessment** - Assess and prioritize vulnerabilities
- 🎯 **MITRE ATT&CK Framework Mapping** - Map threats to MITRE ATT&CK techniques
- 🦠 **IOC Analysis & Malware Detection** - Analyze indicators of compromise
- 🔄 **Real-Time Wazuh Integration** - Direct API connection to Wazuh for live alert fetching
- 🧠 **LangChain-Powered AI** - Advanced semantic search and context-aware responses
- 🔎 **Vector Store Search** - Fast semantic search across security alerts

## Technology Stack

- **Backend**: Django 4.2+
- **Frontend**: HTML5, CSS3, JavaScript (Vanilla)
- **AI Framework**: LangChain with OpenRouter API (GPT-3.5-turbo)
- **Vector Store**: Chroma with HuggingFace Embeddings
- **Database**: SQLite (default, can be changed to PostgreSQL/MySQL)
- **SIEM Integration**: Wazuh API (Real-time alert fetching)

## Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Setup Instructions

1. **Clone or navigate to the project directory**
   ```bash
   cd soc-assistant-django
   ```

2. **Create a virtual environment**
   ```bash
   python -m venv venv
   ```

3. **Activate the virtual environment**
   - Windows:
     ```bash
     venv\Scripts\activate
     ```
   - macOS/Linux:
     ```bash
     source venv/bin/activate
     ```

4. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

5. **Configure environment variables**
   - Copy `.env.example` to `.env`
   - Add your OpenRouter API key and Wazuh credentials to `.env`:
     ```env
     # Django Settings
     SECRET_KEY=your_django_secret_key_here
     DEBUG=True
     
     # OpenRouter API (for AI chatbot)
     OPENROUTER_API_KEY=your_openrouter_api_key_here
     
     # Wazuh API (for alert fetching)
     WAZUH_API_URL=https://localhost:55000
     WAZUH_API_TOKEN=your_wazuh_jwt_token
     WAZUH_API_VERIFY_SSL=False
     
     # Wazuh Indexer (for alert storage)
     WAZUH_INDEXER_URL=https://localhost:9200
     WAZUH_INDEXER_USERNAME=admin
     WAZUH_INDEXER_PASSWORD=your_indexer_password
     ```

6. **Import Wazuh alerts** (if using Wazuh integration)
   ```bash
   # Test API connection first
   python test_wazuh_api.py
   
   # Import alerts from Wazuh API
   python manage.py import_wazuh_alerts --clear
   
   # Index alerts for semantic search
   python manage.py index_alerts_vectorstore --rebuild
   ```

7. **Run database migrations**
   ```bash
   python manage.py migrate
   ```

8. **Start the development server**
   ```bash
   python manage.py runserver
   ```

9. **Optional: Start real-time alert sync** (in a separate terminal)
   ```bash
   python manage.py sync_wazuh_alerts --interval 30
   ```

10. **Access the application**
    Open your browser and navigate to: `http://localhost:8000`

## Project Structure

```
soc-assistant-django/
├── manage.py                 # Django management script
├── requirements.txt          # Python dependencies
├── .env.example             # Environment variables template
├── .gitignore               # Git ignore file
├── README.md                # This file
├── soc_assistant/           # Main Django project
│   ├── __init__.py
│   ├── settings.py          # Django settings
│   ├── urls.py              # URL routing
│   ├── wsgi.py              # WSGI configuration
│   └── asgi.py              # ASGI configuration
├── chat/                    # Chat application
│   ├── __init__.py
│   ├── models.py            # Database models
│   ├── views.py             # View controllers
│   ├── urls.py              # App URL routing
│   ├── services.py          # OpenRouter API service
│   └── templates/           # HTML templates
│       └── chat/
│           └── index.html   # Main chat interface
└── static/                  # Static files
    ├── css/
    │   └── style.css        # Application styles
    └── js/
        └── chat.js          # Frontend JavaScript
```

## Usage

### Quick Actions

The application provides quick action buttons for common security tasks:
- Analyze a suspicious email attachment
- Investigate failed login attempts
- Check for indicators of compromise
- Assess network anomaly severity

### Chat Interface

Simply type your security-related questions or scenarios in the chat input and press Enter or click the send button. The AI assistant will provide detailed, actionable insights.

### Example Queries

- "Analyze a suspicious login attempt from IP 192.168.1.100"
- "What are the investigation steps for a phishing email?"
- "How do I identify indicators of compromise in network traffic?"
- "Explain the MITRE ATT&CK technique T1566"

## API Configuration

### OpenRouter API (Required)

This application uses OpenRouter API to access GPT-3.5-turbo. To get an API key:

1. Visit [OpenRouter.ai](https://openrouter.ai/)
2. Sign up for an account
3. Generate an API key
4. Add the key to your `.env` file

### Wazuh API Integration (Optional but Recommended)

For real-time security alert analysis, configure Wazuh API:

1. **Get Wazuh API Token**:
   ```bash
   curl -k -u wazuh-wui:password -X POST "https://localhost:55000/security/user/authenticate"
   ```

2. **Find Wazuh Indexer Password**:
   - Docker: Check `docker-compose.yml` or `.env` in Wazuh directory
   - Manual: Check `/etc/wazuh-indexer/opensearch-security/internal_users.yml`
   - Default is often `admin` or `SecretPassword`

3. **Add to `.env`**:
   ```env
   WAZUH_API_TOKEN=your_jwt_token_here
   WAZUH_INDEXER_PASSWORD=your_indexer_password_here
   ```

4. **Test Connection**:
   ```bash
   python test_wazuh_api.py
   ```

For detailed Wazuh integration instructions, see `WAZUH_API_MIGRATION.md`.

## Security Considerations

- Never commit your `.env` file or API keys to version control
- Use environment variables for sensitive configuration
- In production, set `DEBUG=False` in your `.env` file
- Consider using a more robust database (PostgreSQL/MySQL) for production
- Implement proper authentication and authorization for production use

## Management Commands

### Wazuh Alert Management

**Import alerts from Wazuh API**:
```bash
# Import all alerts
python manage.py import_wazuh_alerts

# Clear database and import fresh
python manage.py import_wazuh_alerts --clear

# Import only recent alerts (last 24 hours)
python manage.py import_wazuh_alerts --hours 24

# Filter by severity (level 5+)
python manage.py import_wazuh_alerts --severity 5

# Limit number of alerts
python manage.py import_wazuh_alerts --max-alerts 1000
```

**Real-time alert synchronization**:
```bash
# Start continuous sync (checks every 30 seconds)
python manage.py sync_wazuh_alerts

# Custom interval (60 seconds)
python manage.py sync_wazuh_alerts --interval 60

# With initial full sync
python manage.py sync_wazuh_alerts --initial-sync

# Custom lookback window (10 minutes)
python manage.py sync_wazuh_alerts --lookback 10
```

**Vector store indexing** (for semantic search):
```bash
# Index all alerts
python manage.py index_alerts_vectorstore

# Rebuild index from scratch
python manage.py index_alerts_vectorstore --rebuild

# Custom batch size
python manage.py index_alerts_vectorstore --batch-size 50
```

## Development

### Running Tests
```bash
python manage.py test

# Test Wazuh API connection
python test_wazuh_api.py
```

### Creating a Superuser
```bash
python manage.py createsuperuser
```

### Accessing Django Admin
Navigate to `http://localhost:8000/admin` after creating a superuser.

## Deployment

For production deployment:

1. Set `DEBUG=False` in `.env`
2. Configure `ALLOWED_HOSTS` in `settings.py`
3. Use a production-grade database
4. Set up a proper web server (Nginx/Apache)
5. Use WSGI server like Gunicorn
6. Configure HTTPS/SSL certificates
7. Set up proper logging and monitoring

## Contributing

Contributions are welcome! Please feel free to submit issues or pull requests.

## License

This project is provided as-is for educational and professional use.

## Support

For issues or questions, please open an issue on the project repository.

## Documentation

- `LANGCHAIN_IMPLEMENTATION.md` - LangChain integration details
- `LANGCHAIN_ONLY_MODE.md` - LangChain-only architecture
- `WAZUH_API_MIGRATION.md` - Complete Wazuh API integration guide
- `API_MIGRATION_SUMMARY.md` - Quick migration summary
- `DATABASE_QUERY_FIX.md` - Database query improvements

## Acknowledgments

- Built with Django and LangChain
- Powered by OpenRouter API (GPT-3.5-turbo)
- Vector search with Chroma and HuggingFace
- SIEM integration with Wazuh
- Inspired by the need for accessible AI-powered security analysis tools

