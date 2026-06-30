// SOC Assistant Chat Application — v2
// Conversation history is loaded from the server (no more frontend-only memory).
(function () {
    'use strict';

    // ── State ────────────────────────────────────────────────────────────────
    const state = {
        conversationId: null,   // active conversation slug
        isLoading:      false,
    };

    // ── DOM refs ─────────────────────────────────────────────────────────────
    const chatMessages        = document.getElementById('chatMessages');
    const messageInput        = document.getElementById('messageInput');
    const sendButton          = document.getElementById('sendButton');
    const quickActionButtons  = document.querySelectorAll('.quick-action-btn');
    const newChatBtn          = document.getElementById('newChatBtn');
    const conversationList    = document.getElementById('conversationList');
    const sidebarToggle       = document.getElementById('sidebarToggle');
    const sidebar             = document.getElementById('sidebar');
    const welcomeMsg          = document.getElementById('welcomeMsg');
    const quickActions        = document.getElementById('quickActions');

    // ── Utilities ────────────────────────────────────────────────────────────

    function generateId() {
        return ([1e7] + -1e3 + -4e3 + -8e3 + -1e11)
            .replace(/[018]/g, c =>
                (c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> c / 4).toString(16)
            ).replace(/-/g, '').substring(0, 16);
    }

    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrftoken"]');
        if (meta) return meta.getAttribute('content');
        const cookie = document.cookie.split(';')
            .find(c => c.trim().startsWith('csrftoken='));
        return cookie ? cookie.split('=')[1].trim() : '';
    }

    function formatTimestamp(isoOrDate) {
        const d = isoOrDate instanceof Date ? isoOrDate : new Date(isoOrDate);
        return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
    }

    function timeAgo(isoString) {
        const d    = new Date(isoString);
        const now  = new Date();
        const secs = Math.floor((now - d) / 1000);
        if (secs < 60)         return 'just now';
        if (secs < 3600)       return `${Math.floor(secs / 60)}m ago`;
        if (secs < 86400)      return `${Math.floor(secs / 3600)}h ago`;
        if (secs < 86400 * 7)  return `${Math.floor(secs / 86400)}d ago`;
        return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    }

    function autoResizeTextarea() {
        messageInput.style.height = 'auto';
        messageInput.style.height = Math.min(messageInput.scrollHeight, 120) + 'px';
    }

    function scrollToBottom() {
        chatMessages.scrollTo({ top: chatMessages.scrollHeight, behavior: 'smooth' });
    }

    // ── Markdown-like formatter (unchanged from v1) ───────────────────────────
    function formatMessageText(text) {
        // Code blocks first (``` ... ```)
        text = text.replace(/```(\w*)\n?([\s\S]*?)```/g, (_, lang, code) => {
            const escaped = code
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;');
            return `<pre><code class="lang-${lang || 'text'}">${escaped}</code></pre>`;
        });

        // Inline code
        text = text.replace(/`([^`]+)`/g, '<code>$1</code>');

        // Bold / italic
        text = text.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>');
        text = text.replace(/\*([^*]+?)\*/g, '<em>$1</em>');

        const lines         = text.split('\n');
        const formattedLines = [];
        let inOL = false, inUL = false;

        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];

            // Already HTML (code blocks)
            if (line.startsWith('<pre>') || line.startsWith('</pre>')) {
                if (inOL) { formattedLines.push('</ol>'); inOL = false; }
                if (inUL) { formattedLines.push('</ul>'); inUL = false; }
                formattedLines.push(line);
                continue;
            }

            const trimmed      = line.trim();
            const numberedMatch = trimmed.match(/^(\d+)\.\s+(.+)$/);
            const bulletMatch   = trimmed.match(/^[•\-\*]\s+(.+)$/);

            if (numberedMatch) {
                if (inUL) { formattedLines.push('</ul>'); inUL = false; }
                if (!inOL) { formattedLines.push('<ol>'); inOL = true; }
                formattedLines.push(`<li>${numberedMatch[2]}</li>`);
            } else if (bulletMatch) {
                if (inOL) { formattedLines.push('</ol>'); inOL = false; }
                if (!inUL) { formattedLines.push('<ul>'); inUL = true; }
                formattedLines.push(`<li>${bulletMatch[1]}</li>`);
            } else {
                if (inOL) { formattedLines.push('</ol>'); inOL = false; }
                if (inUL) { formattedLines.push('</ul>'); inUL = false; }
                if (trimmed) {
                    formattedLines.push(`<p>${trimmed}</p>`);
                } else {
                    formattedLines.push('<br>');
                }
            }
        }
        if (inOL) formattedLines.push('</ol>');
        if (inUL) formattedLines.push('</ul>');
        return formattedLines.join('');
    }

    // ── Render a message bubble ───────────────────────────────────────────────
    function addMessageToUI(message) {
        // Hide welcome message once there are real messages
        if (welcomeMsg) welcomeMsg.style.display = 'none';

        const msgDiv = document.createElement('div');
        msgDiv.className = `message ${message.type}-message`;

        const content = document.createElement('div');
        content.className = 'message-content';

        const avatar = document.createElement('div');
        avatar.className = 'message-avatar';
        avatar.innerHTML = message.type === 'user'
            ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path><circle cx="12" cy="7" r="4"></circle></svg>'
            : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg"><path d="M12 2L14.4 9.6L22 12L14.4 14.4L12 22L9.6 14.4L2 12L9.6 9.6L12 2Z" fill="currentColor"/></svg>';

        const bubble = document.createElement('div');
        bubble.className = 'message-bubble';

        const textEl = document.createElement('div');
        textEl.className = 'message-text';
        if (message.type === 'assistant') {
            textEl.innerHTML = formatMessageText(message.text);
        } else {
            textEl.textContent = message.text;
        }

        const ts = document.createElement('span');
        ts.className = 'message-timestamp';
        ts.textContent = formatTimestamp(message.timestamp || new Date());

        bubble.appendChild(textEl);
        bubble.appendChild(ts);
        content.appendChild(avatar);
        content.appendChild(bubble);
        msgDiv.appendChild(content);
        chatMessages.appendChild(msgDiv);
        scrollToBottom();
    }

    // ── Loading indicator ────────────────────────────────────────────────────
    function showLoadingIndicator() {
        const div = document.createElement('div');
        div.className = 'message assistant-message';
        div.id = 'loadingIndicator';
        div.innerHTML = `
            <div class="message-content">
                <div class="message-avatar">
                    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
                        <path d="M12 2L14.4 9.6L22 12L14.4 14.4L12 22L9.6 14.4L2 12L9.6 9.6L12 2Z" fill="currentColor"/>
                    </svg>
                </div>
                <div class="message-bubble loading">
                    <div class="typing-indicator"><span></span><span></span><span></span></div>
                </div>
            </div>`;
        chatMessages.appendChild(div);
        scrollToBottom();
    }

    function removeLoadingIndicator() {
        const el = document.getElementById('loadingIndicator');
        if (el) el.remove();
    }

    // ── Send/receive ─────────────────────────────────────────────────────────
    function setLoading(loading) {
        state.isLoading = loading;
        messageInput.disabled = loading;
        quickActionButtons.forEach(b => { b.disabled = loading; });
        if (loading) {
            sendButton.classList.add('disabled');
        } else {
            sendButton.classList.remove('disabled');
            handleInputChange();
        }
    }

    function handleInputChange() {
        const hasValue = messageInput.value.trim().length > 0;
        if (hasValue && !state.isLoading) {
            sendButton.classList.remove('disabled');
        } else {
            sendButton.classList.add('disabled');
        }
    }

    function handleKeyPress(e) {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            handleSendMessage();
        }
    }

    async function handleSendMessage() {
        const message = messageInput.value.trim();
        if (!message || state.isLoading) return;

        // Ensure we have a conversation ID
        if (!state.conversationId) {
            state.conversationId = generateId();
            saveLastConversationId(state.conversationId);
        }

        // Render user bubble immediately
        addMessageToUI({ type: 'user', text: message, timestamp: new Date() });

        messageInput.value = '';
        messageInput.style.height = 'auto';
        handleInputChange();
        setLoading(true);
        showLoadingIndicator();

        try {
            const response = await fetch('/api/send-message/', {
                method:  'POST',
                headers: { 'Content-Type': 'application/json', 'X-CSRFToken': getCsrfToken() },
                body:    JSON.stringify({
                    message:         message,
                    conversation_id: state.conversationId,
                    // conversation_history is intentionally omitted —
                    // the server loads it from the DB now.
                }),
            });

            const data = await response.json();
            removeLoadingIndicator();

            if (response.ok && data.success) {
                addMessageToUI({ type: 'assistant', text: data.response, timestamp: new Date() });
                // Refresh sidebar so new/updated conversation appears
                await loadConversationList();
            } else {
                addMessageToUI({
                    type:      'assistant',
                    text:      `Error: ${data.error || 'Unknown error occurred'}\n\nPlease check your API configuration and try again.`,
                    timestamp: new Date(),
                });
            }
        } catch (err) {
            removeLoadingIndicator();
            addMessageToUI({
                type:      'assistant',
                text:      `Error: ${err.message || 'Failed to connect to server'}\n\nPlease check your connection and try again.`,
                timestamp: new Date(),
            });
        } finally {
            setLoading(false);
        }
    }

    // ── Conversation persistence (localStorage for last-used ID) ─────────────
    function saveLastConversationId(id) {
        try { localStorage.setItem('soc_last_conversation', id); } catch (_) {}
    }

    function loadLastConversationId() {
        try { return localStorage.getItem('soc_last_conversation'); } catch (_) { return null; }
    }

    // ── Conversation sidebar ─────────────────────────────────────────────────
    async function loadConversationList() {
        try {
            const res  = await fetch('/api/conversations/');
            const data = await res.json();
            if (!data.success) return;

            renderSidebar(data.conversations);
        } catch (err) {
            console.warn('Could not load conversations:', err);
        }
    }

    function renderSidebar(conversations) {
        conversationList.innerHTML = '';

        if (!conversations || conversations.length === 0) {
            conversationList.innerHTML = '<div class="sidebar-empty">No conversations yet</div>';
            return;
        }

        conversations.forEach(conv => {
            const item = document.createElement('div');
            item.className = 'conv-item' +
                (conv.conversation_id === state.conversationId ? ' active' : '');
            item.dataset.id = conv.conversation_id;

            const title = document.createElement('div');
            title.className = 'conv-title';
            title.textContent = conv.title || 'New Conversation';

            const meta = document.createElement('div');
            meta.className = 'conv-meta';
            meta.textContent = timeAgo(conv.last_active);

            const delBtn = document.createElement('button');
            delBtn.className = 'conv-delete';
            delBtn.title = 'Delete conversation';
            delBtn.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4h6v2"/></svg>`;
            delBtn.addEventListener('click', async e => {
                e.stopPropagation();
                await deleteConversation(conv.conversation_id);
            });

            item.appendChild(title);
            item.appendChild(meta);
            item.appendChild(delBtn);
            item.addEventListener('click', () => switchToConversation(conv.conversation_id));
            conversationList.appendChild(item);
        });
    }

    async function switchToConversation(id) {
        if (id === state.conversationId) return;

        state.conversationId = id;
        saveLastConversationId(id);

        // Clear chat window
        clearChatWindow();

        // Load messages from server
        try {
            const res  = await fetch(`/api/conversations/${id}/`);
            const data = await res.json();
            if (data.success && data.messages.length > 0) {
                if (welcomeMsg) welcomeMsg.style.display = 'none';
                data.messages.forEach(m => addMessageToUI(m));
            }
        } catch (err) {
            console.warn('Could not load conversation:', err);
        }

        // Highlight active in sidebar
        document.querySelectorAll('.conv-item').forEach(el => {
            el.classList.toggle('active', el.dataset.id === id);
        });
    }

    async function deleteConversation(id) {
        try {
            await fetch(`/api/conversations/${id}/delete/`, {
                method:  'POST',
                headers: { 'X-CSRFToken': getCsrfToken() },
            });
        } catch (_) {}

        if (id === state.conversationId) {
            startNewChat();
        } else {
            await loadConversationList();
        }
    }

    function startNewChat() {
        state.conversationId = generateId();
        saveLastConversationId(state.conversationId);
        clearChatWindow();
        messageInput.focus();
        loadConversationList();
    }

    function clearChatWindow() {
        // Remove all messages except the welcome placeholder
        Array.from(chatMessages.children).forEach(child => {
            if (child.id !== 'welcomeMsg') child.remove();
        });
        if (welcomeMsg) welcomeMsg.style.display = '';
    }

    // ── Sidebar toggle ───────────────────────────────────────────────────────
    function toggleSidebar() {
        sidebar.classList.toggle('collapsed');
        try {
            localStorage.setItem('soc_sidebar_open', !sidebar.classList.contains('collapsed'));
        } catch (_) {}
    }

    function restoreSidebarState() {
        try {
            const open = localStorage.getItem('soc_sidebar_open');
            if (open === 'false') sidebar.classList.add('collapsed');
        } catch (_) {}
    }

    // ── Boot sequence ─────────────────────────────────────────────────────────
    async function init() {
        // Restore sidebar visibility
        restoreSidebarState();

        // Load conversation list
        await loadConversationList();

        // Restore last-used conversation or start fresh
        const lastId = loadLastConversationId();
        if (lastId) {
            // Check if it actually exists in DB
            try {
                const res  = await fetch(`/api/conversations/${lastId}/`);
                const data = await res.json();
                if (data.success && data.messages.length > 0) {
                    state.conversationId = lastId;
                    if (welcomeMsg) welcomeMsg.style.display = 'none';
                    data.messages.forEach(m => addMessageToUI(m));
                    // Highlight active
                    document.querySelectorAll('.conv-item').forEach(el => {
                        el.classList.toggle('active', el.dataset.id === lastId);
                    });
                } else {
                    state.conversationId = generateId();
                    saveLastConversationId(state.conversationId);
                }
            } catch (_) {
                state.conversationId = generateId();
                saveLastConversationId(state.conversationId);
            }
        } else {
            state.conversationId = generateId();
            saveLastConversationId(state.conversationId);
        }

        // Event listeners
        sendButton.addEventListener('click', e => { e.preventDefault(); handleSendMessage(); });
        messageInput.addEventListener('input', handleInputChange);
        messageInput.addEventListener('input', autoResizeTextarea);
        messageInput.addEventListener('keypress', handleKeyPress);

        quickActionButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                messageInput.value = btn.getAttribute('data-action');
                handleInputChange();
                autoResizeTextarea();
                messageInput.focus();
            });
        });

        newChatBtn.addEventListener('click', startNewChat);
        sidebarToggle.addEventListener('click', toggleSidebar);
    }

    init();
})();
