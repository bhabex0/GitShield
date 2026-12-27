"""
Slack Integration - Full Slack Bot/App integration for notifications,
interactive messages, slash commands, and workflow automation.
"""

import os
import json
import logging
import hmac
import hashlib
import time
from pathlib import Path
from typing import Dict, List, Optional, Any, Set, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
import requests
import threading
from urllib.parse import parse_qs

logger = logging.getLogger(__name__)


class SlackEventType(Enum):
    APP_MENTION = "app_mention"
    MESSAGE = "message"
    REACTION_ADDED = "reaction_added"
    REACTION_REMOVED = "reaction_removed"
    CHANNEL_CREATED = "channel_created"
    CHANNEL_DELETED = "channel_deleted"
    CHANNEL_ARCHIVE = "channel_archive"
    CHANNEL_UNARCHIVE = "channel_unarchive"
    CHANNEL_RENAME = "channel_rename"
    CHANNEL_SHARED = "channel_shared"
    CHANNEL_UNSHARED = "channel_unshared"
    MEMBER_JOINED_CHANNEL = "member_joined_channel"
    MEMBER_LEFT_CHANNEL = "member_left_channel"
    USER_CHANGE = "user_change"
    TEAM_JOIN = "team_join"
    USER_PROFILE_CHANGED = "user_profile_changed"
    FILE_SHARED = "file_shared"
    FILE_PUBLIC = "file_public"
    FILE_DELETED = "file_deleted"
    PIN_ADDED = "pin_added"
    PIN_REMOVED = "pin_removed"
    EMOJI_CHANGED = "emoji_changed"
    COMMANDS = "commands"
    SHORTCUTS = "shortcuts"
    VIEW_SUBMISSION = "view_submission"
    VIEW_CLOSED = "view_closed"
    BLOCK_ACTIONS = "block_actions"
    MESSAGE_ACTION = "message_action"
    DIALOG_SUBMISSION = "dialog_submission"
    DIALOG_CANCELLATION = "dialog_cancellation"
    DIALOG_SUGGESTION = "dialog_suggestion"
    MESSAGE_CHANGED = "message_changed"
    MESSAGE_DELETED = "message_deleted"
    LINK_SHARED = "link_shared"
    APP_HOME_OPENED = "app_home_opened"
    APP_UNINSTALLED = "app_uninstalled"
    TOKENS_REVOKED = "tokens_revoked"
    APP_RATE_LIMITED = "app_rate_limited"


@dataclass
class SlackConfig:
    bot_token: str  # xoxb-...
    signing_secret: str
    app_token: str = ""  # xapp-... for Socket Mode
    client_id: str = ""
    client_secret: str = ""
    redirect_url: str = ""
    scopes: List[str] = field(default_factory=lambda: [
        "chat:write", "chat:write.public", "chat:write.customize",
        "channels:read", "channels:write", "channels:manage",
        "groups:read", "groups:write",
        "im:read", "im:write",
        "mpim:read", "mpim:write",
        "reactions:read", "reactions:write",
        "pins:read", "pins:write",
        "files:read", "files:write",
        "chat:write",
        "commands",
        "chat:write.customize",
        "links:read", "links:write",
        "reminders:read", "reminders:write",
        "users:read", "users:read.email",
        "users.profile:read",
        "channels:history", "groups:history", "im:history", "mpim:history",
        "reactions:read",
        "pins:read",
        "reactions:write",
        "pins:write",
        "chat:write.public",
        "chat:write.customize",
        "admin.conversations:read", "admin.conversations:write"
    ])
    socket_mode: bool = True
    verify_ssl: bool = True
    timeout: int = 30


@dataclass
class SlackUser:
    id: str
    team_id: str
    name: str
    real_name: str
    display_name: str
    email: str = ""
    is_bot: bool = False
    is_admin: bool = False
    is_owner: bool = False
    is_primary_owner: bool = False
    is_restricted: bool = False
    is_ultra_restricted: bool = False
    timezone: str = ""
    tz_label: str = ""
    tz_offset: int = 0
    profile: Dict = field(default_factory=dict)
    updated: int = 0


@dataclass
class SlackChannel:
    id: str
    name: str
    is_channel: bool
    is_group: bool
    is_im: bool
    is_mpim: bool
    is_private: bool
    is_archived: bool
    is_general: bool
    is_shared: bool
    is_org_shared: bool
    creator: str
    created: int
    name_normalized: str
    topic: Dict = field(default_factory=dict)
    purpose: Dict = field(default_factory=dict)
    member_count: int = 0
    members: List[str] = field(default_factory=list)


@dataclass
class SlackMessage:
    ts: str
    user: str
    text: str
    channel: str
    thread_ts: str = ""
    reply_count: int = 0
    reply_users_count: int = 0
    latest_reply: str = ""
    reactions: List[Dict] = field(default_factory=list)
    blocks: List[Dict] = field(default_factory=list)
    attachments: List[Dict] = field(default_factory=list)
    files: List[Dict] = field(default_factory=list)
    subtype: str = ""
    bot_id: str = ""
    app_id: str = ""
    edited: Dict = field(default_factory=dict)


@dataclass
class SlackReaction:
    name: str
    count: int
    users: List[str] = field(default_factory=list)


class SlackIntegration:
    """Full Slack integration with Bot, Socket Mode, Webhooks, and Interactive components."""
    
    def __init__(self, config: SlackConfig):
        self.config = config
        self.bot_token = config.bot_token
        self.signing_secret = config.signing_secret
        self.app_token = config.app_token
        
        self.base_url = "https://slack.com/api"
        self.session = requests.Session()
        self.session.headers.update({
            'Authorization': f'Bearer {self.bot_token}',
            'Content-Type': 'application/json'
        })
        
        # Event handlers
        self.event_handlers: Dict[str, List[Callable]] = defaultdict(list)
        self.command_handlers: Dict[str, Callable] = {}
        self.shortcut_handlers: Dict[str, Callable] = {}
        self.action_handlers: Dict[str, Callable] = {}
        self.view_handlers: Dict[str, Callable] = {}
        self.message_handlers: List[Callable] = []
        
        # Socket Mode
        self.socket_mode = config.socket_mode and bool(config.app_token)
        self._socket_thread = None
        self._running = False
        self._lock = threading.RLock()
        
        # Rate limiting
        self._rate_limits: Dict[str, datetime] = {}
        self._rate_limit_lock = threading.Lock()
    
    def _get_headers(self) -> Dict[str, str]:
        return {
            'Authorization': f'Bearer {self.bot_token}',
            'Content-Type': 'application/json'
        }
    
    def _request(self, method: str, endpoint: str, **kwargs) -> requests.Response:
        url = f"{self.base_url}{endpoint}"
        kwargs.setdefault('headers', {'Authorization': f'Bearer {self.bot_token}', 'Content-Type': 'application/json'})
        kwargs.setdefault('timeout', self.config.timeout)
        
        for attempt in range(3):
            try:
                response = self.session.request(method, url, **kwargs)
                
                if response.status_code == 429:
                    retry_after = int(response.headers.get('Retry-After', 1))
                    time.sleep(retry_after)
                    continue
                
                if response.status_code >= 500:
                    if attempt < 2:
                        time.sleep(2 ** attempt)
                        continue
                
                return response
            
            except requests.RequestException as e:
                if attempt == 2:
                    raise
                time.sleep(2 ** attempt)
        
        raise Exception(f"Max retries exceeded for {method} {endpoint}")
    
    def _api_call(self, method: str, endpoint: str, **kwargs) -> Dict:
        response = self._request(method, endpoint, **kwargs)
        response.raise_for_status()
        data = response.json()
        
        if not data.get('ok', False):
            error = data.get('error', 'unknown_error')
            if error == 'ratelimited':
                raise Exception("Rate limited")
            raise Exception(f"Slack API error: {error}")
        
        return data
    
    def api_call(self, method: str, **kwargs) -> Dict:
        """Make Slack API call."""
        return self._api_call('POST', f'/{method}', json=kwargs)
    
    # ==================== Authentication ====================
    
    def test_auth(self) -> Dict:
        """Test authentication."""
        return self.api_call('auth.test')
    
    def verify_signature(self, timestamp: str, signature: str, body: bytes) -> bool:
        """Verify Slack request signature."""
        basestring = f"v0:{timestamp}:{body.decode()}"
        expected = 'v0=' + hmac.new(
            self.signing_secret.encode(),
            basestring.encode(),
            hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(expected, signature)
    
    def verify_request(self, timestamp: str, signature: str, body: bytes) -> bool:
        """Verify request is from Slack and not replayed."""
        if abs(time.time() - int(timestamp)) > 60 * 5:
            return False  # Timestamp too old
        return self.verify_signature(timestamp, signature, body)
    
    # ==================== User/Channel Operations ====================
    
    def get_user(self, user_id: str) -> Optional[SlackUser]:
        try:
            data = self.api_call('users.info', user=user_id)
            user_data = data['user']
            return SlackUser(
                id=user_data['id'],
                team_id=user_data.get('team_id', ''),
                name=user_data.get('name', ''),
                real_name=user_data.get('real_name', ''),
                display_name=user_data.get('profile', {}).get('display_name', ''),
                email=user_data.get('profile', {}).get('email', ''),
                is_bot=user_data.get('is_bot', False),
                is_admin=user_data.get('is_admin', False),
                is_owner=user_data.get('is_owner', False),
                is_primary_owner=user_data.get('is_primary_owner', False),
                is_restricted=user_data.get('is_restricted', False),
                is_ultra_restricted=user_data.get('is_ultra_restricted', False),
                timezone=user_data.get('tz', ''),
                tz_label=user_data.get('tz_label', ''),
                tz_offset=user_data.get('tz_offset', 0),
                profile=user_data.get('profile', {}),
                updated=user_data.get('updated', 0)
            )
        except Exception as e:
            logger.error(f"Failed to get user {user_id}: {e}")
            return None
    
    def list_users(self, limit: int = 200) -> List[SlackUser]:
        users = []
        cursor = None
        while True:
            params = {'limit': min(limit, 200)}
            if cursor:
                params['cursor'] = cursor
            data = self.api_call('users.list', **params)
            for u in data.get('members', []):
                users.append(SlackUser(
                    id=u['id'],
                    team_id=u.get('team_id', ''),
                    name=u.get('name', ''),
                    real_name=u.get('real_name', ''),
                    display_name=u.get('profile', {}).get('display_name', ''),
                    email=u.get('profile', {}).get('email', ''),
                    is_bot=u.get('is_bot', False),
                    is_admin=u.get('is_admin', False),
                    is_owner=u.get('is_owner', False),
                    is_primary_owner=u.get('is_primary_owner', False),
                    is_restricted=u.get('is_restricted', False),
                    is_ultra_restricted=u.get('is_ultra_restricted', False),
                    timezone=u.get('tz', ''),
                    tz_label=u.get('tz_label', ''),
                    tz_offset=u.get('tz_offset', 0),
                    profile=u.get('profile', {}),
                    updated=u.get('updated', 0)
                ))
            cursor = data.get('response_metadata', {}).get('next_cursor')
            if not cursor:
                break
        return users
    
    def get_channel(self, channel_id: str) -> Optional[SlackChannel]:
        try:
            data = self.api_call('conversations.info', channel=channel_id)
            ch = data['channel']
            return SlackChannel(
                id=ch['id'],
                name=ch.get('name', ''),
                is_channel=ch.get('is_channel', False),
                is_group=ch.get('is_group', False),
                is_im=ch.get('is_im', False),
                is_mpim=ch.get('is_mpim', False),
                is_private=ch.get('is_private', False),
                is_archived=ch.get('is_archived', False),
                is_general=ch.get('is_general', False),
                is_shared=ch.get('is_shared', False),
                is_org_shared=ch.get('is_org_shared', False),
                creator=ch.get('creator', ''),
                created=ch.get('created', 0),
                name_normalized=ch.get('name_normalized', ''),
                topic=ch.get('topic', {}),
                purpose=ch.get('purpose', {}),
                member_count=len(ch.get('members', [])),
                members=ch.get('members', [])
            )
        except Exception as e:
            logger.error(f"Failed to get channel {channel_id}: {e}")
            return None
    
    def list_channels(self, types: List[str] = None, limit: int = 200) -> List[SlackChannel]:
        channels = []
        cursor = None
        types_str = ','.join(types) if types else 'public_channel,private_channel'
        
        while True:
            params = {'limit': min(limit, 200), 'types': types_str}
            if cursor:
                params['cursor'] = cursor
            data = self.api_call('conversations.list', **params)
            for ch in data.get('channels', []):
                channels.append(SlackChannel(
                    id=ch['id'],
                    name=ch.get('name', ''),
                    is_channel=ch.get('is_channel', False),
                    is_group=ch.get('is_group', False),
                    is_im=ch.get('is_im', False),
                    is_mpim=ch.get('is_mpim', False),
                    is_private=ch.get('is_private', False),
                    is_archived=ch.get('is_archived', False),
                    is_general=ch.get('is_general', False),
                    is_shared=ch.get('is_shared', False),
                    is_org_shared=ch.get('is_org_shared', False),
                    creator=ch.get('creator', ''),
                    created=ch.get('created', 0),
                    name_normalized=ch.get('name_normalized', ''),
                    topic=ch.get('topic', {}),
                    purpose=ch.get('purpose', {}),
                    member_count=len(ch.get('members', [])),
                    members=ch.get('members', [])
                ))
            cursor = data.get('response_metadata', {}).get('next_cursor')
            if not cursor:
                break
        return channels
    
    def create_channel(self, name: str, is_private: bool = False) -> Dict:
        return self.api_call('conversations.create', name=name, is_private=is_private)
    
    def archive_channel(self, channel_id: str) -> bool:
        self.api_call('conversations.archive', channel=channel_id)
        return True
    
    def join_channel(self, channel_id: str) -> bool:
        self.api_call('conversations.join', channel=channel_id)
        return True
    
    def invite_to_channel(self, channel_id: str, user_ids: List[str]) -> bool:
        self.api_call('conversations.invite', channel=channel_id, users=','.join(user_ids))
        return True
    
    # ==================== Messaging ====================
    
    def send_message(self, channel: str, text: str = None, blocks: List[Dict] = None,
                    thread_ts: str = None, reply_broadcast: bool = False,
                    unfurl_links: bool = True, unfurl_media: bool = True,
                    icon_emoji: str = None, icon_url: str = None,
                    username: str = None, attachments: List[Dict] = None) -> Dict:
        """Send a message to a channel."""
        payload = {
            'channel': channel
        }
        if text:
            payload['text'] = text
        if blocks:
            payload['blocks'] = blocks
        if thread_ts:
            payload['thread_ts'] = thread_ts
            payload['reply_broadcast'] = reply_broadcast
        payload['unfurl_links'] = unfurl_links
        payload['unfurl_media'] = unfurl_media
        if icon_emoji:
            payload['icon_emoji'] = icon_emoji
        if icon_url:
            payload['icon_url'] = icon_url
        if username:
            payload['username'] = username
        if attachments:
            payload['attachments'] = attachments
        
        return self.api_call('chat.postMessage', **payload)
    
    def update_message(self, channel: str, ts: str, text: str = None,
                      blocks: List[Dict] = None, attachments: List[Dict] = None) -> Dict:
        payload = {'channel': channel, 'ts': ts}
        if text is not None:
            payload['text'] = text
        if blocks is not None:
            payload['blocks'] = blocks
        if attachments is not None:
            payload['attachments'] = attachments
        return self.api_call('chat.update', **payload)
    
    def delete_message(self, channel: str, ts: str) -> bool:
        self.api_call('chat.delete', channel=channel, ts=ts)
        return True
    
    def send_ephemeral(self, channel: str, user: str, text: str = None,
                      blocks: List[Dict] = None, attachments: List[Dict] = None) -> Dict:
        payload = {
            'channel': channel,
            'user': user
        }
        if text:
            payload['text'] = text
        if blocks:
            payload['blocks'] = blocks
        if attachments:
            payload['attachments'] = attachments
        return self.api_call('chat.postEphemeral', **payload)
    
    def get_message(self, channel: str, ts: str) -> Optional[SlackMessage]:
        try:
            data = self.api_call('conversations.history', channel=channel, latest=ts, limit=1, inclusive=True)
            messages = data.get('messages', [])
            if messages:
                return self._parse_message(messages[0])
        except Exception as e:
            logger.error(f"Failed to get message: {e}")
        return None
    
    def get_thread_replies(self, channel: str, thread_ts: str, limit: int = 100) -> List[SlackMessage]:
        data = self.api_call('conversations.replies', channel=channel, ts=thread_ts, limit=limit)
        return [self._parse_message(m) for m in data.get('messages', [])]
    
    def _parse_message(self, data: Dict) -> SlackMessage:
        return SlackMessage(
            ts=data.get('ts', ''),
            user=data.get('user', ''),
            text=data.get('text', ''),
            channel=data.get('channel', ''),
            thread_ts=data.get('thread_ts', ''),
            reply_count=data.get('reply_count', 0),
            reply_users_count=data.get('reply_users_count', 0),
            latest_reply=data.get('latest_reply', ''),
            reactions=data.get('reactions', []),
            blocks=data.get('blocks', []),
            attachments=data.get('attachments', []),
            files=data.get('files', []),
            subtype=data.get('subtype', ''),
            bot_id=data.get('bot_id', ''),
            app_id=data.get('app_id', ''),
            edited=data.get('edited', {})
        )
    
    def add_reaction(self, channel: str, timestamp: str, name: str) -> bool:
        self.api_call('reactions.add', channel=channel, timestamp=timestamp, name=name)
        return True
    
    def remove_reaction(self, channel: str, timestamp: str, name: str) -> bool:
        self.api_call('reactions.remove', channel=channel, timestamp=timestamp, name=name)
        return True
    
    def get_reactions(self, channel: str, timestamp: str) -> List[SlackReaction]:
        data = self.api_call('reactions.get', channel=channel, timestamp=timestamp)
        reactions = []
        for r in data.get('message', {}).get('reactions', []):
            reactions.append(SlackReaction(
                name=r['name'],
                count=r['count'],
                users=r.get('users', [])
            ))
        return reactions
    
    # ==================== Blocks/Interactive Components ====================
    
    def open_modal(self, trigger_id: str, view: Dict) -> Dict:
        return self.api_call('views.open', trigger_id=trigger_id, view=view)
    
    def update_modal(self, view_id: str, view: Dict) -> Dict:
        return self.api_call('views.update', view_id=view_id, view=view)
    
    def push_modal(self, trigger_id: str, view: Dict) -> Dict:
        return self.api_call('views.push', trigger_id=trigger_id, view=view)
    
    def publish_home_tab(self, user_id: str, view: Dict) -> Dict:
        return self.api_call('views.publish', user_id=user_id, view=view)
    
    # ==================== Slash Commands ====================
    
    def register_command(self, command: str, handler: Callable, description: str = "", usage_hint: str = ""):
        """Register slash command handler."""
        self.command_handlers[command] = {
            'handler': handler,
            'description': description,
            'usage_hint': usage_hint
        }
    
    def handle_command(self, payload: Dict) -> Dict:
        """Handle slash command."""
        command = payload.get('command', '')
        handler_info = self.command_handlers.get(command)
        if not handler_info:
            return {'response_type': 'ephemeral', 'text': f'Unknown command: {command}'}
        
        try:
            result = handler_info['handler'](payload)
            if isinstance(result, str):
                return {'response_type': 'in_channel', 'text': result}
            elif isinstance(result, dict):
                return result
            return {'response_type': 'ephemeral', 'text': str(result)}
        except Exception as e:
            logger.error(f"Command handler failed: {e}")
            return {'response_type': 'ephemeral', 'text': f'Error: {str(e)}'}
    
    # ==================== Shortcuts ====================
    
    def register_shortcut(self, callback_id: str, handler: Callable):
        """Register global/message shortcut handler."""
        self.shortcut_handlers[callback_id] = handler
    
    def handle_shortcut(self, payload: Dict) -> Dict:
        callback_id = payload.get('callback_id', '')
        handler = self.shortcut_handlers.get(callback_id)
        if not handler:
            return {'response_type': 'ephemeral', 'text': 'Unknown shortcut'}
        
        try:
            return handler(payload)
        except Exception as e:
            logger.error(f"Shortcut handler failed: {e}")
            return {'response_type': 'ephemeral', 'text': f'Error: {str(e)}'}
    
    # ==================== Interactive Components ====================
    
    def register_action(self, action_id: str, handler: Callable):
        """Register block action handler."""
        self.action_handlers[action_id] = handler
    
    def handle_block_actions(self, payload: Dict) -> Dict:
        """Handle block actions (buttons, select menus, etc.)."""
        actions = payload.get('actions', [])
        results = []
        
        for action in actions:
            action_id = action.get('action_id', '')
            handler = self.action_handlers.get(action_id)
            if handler:
                try:
                    result = handler(payload, action)
                    if result:
                        results.append(result)
                except Exception as e:
                    logger.error(f"Action handler failed: {e}")
        
        return {'response_type': 'ephemeral', 'text': 'Actions processed'} if results else {}
    
    def register_view_handler(self, callback_id: str, handler: Callable):
        """Register view submission handler."""
        self.view_handlers[callback_id] = handler
    
    def handle_view_submission(self, payload: Dict) -> Dict:
        """Handle modal/view submission."""
        callback_id = payload.get('view', {}).get('callback_id', '')
        handler = self.view_handlers.get(callback_id)
        
        if not handler:
            return {'response_action': 'errors', 'errors': {'': 'Unknown callback_id'}}
        
        try:
            return handler(payload)
        except Exception as e:
            logger.error(f"View submission handler failed: {e}")
            return {'response_action': 'errors', 'errors': {'': str(e)}}
    
    # ==================== Event Handling ====================
    
    def register_event_handler(self, event_type: str, handler: Callable):
        """Register event handler."""
        self.event_handlers[event_type].append(handler)
    
    def register_message_handler(self, handler: Callable):
        """Register message handler."""
        self.message_handlers.append(handler)
    
    def handle_event(self, event: Dict) -> List[Any]:
        """Process incoming event."""
        event_type = event.get('type', '')
        results = []
        
        # Handle specific event type
        handlers = self.event_handlers.get(event_type, [])
        for handler in handlers:
            try:
                result = handler(event)
                if result:
                    results.append(result)
            except Exception as e:
                logger.error(f"Event handler failed for {event_type}: {e}")
        
        # Handle messages
        if event_type == 'message':
            for handler in self.message_handlers:
                try:
                    result = handler(event)
                    if result:
                        results.append(result)
                except Exception as e:
                    logger.error(f"Message handler failed: {e}")
        
        return results
    
    # ==================== Socket Mode ====================
    
    def start_socket_mode(self):
        """Start Socket Mode connection."""
        if not self.app_token:
            raise ValueError("App token required for Socket Mode")
        
        if self._running:
            return
        
        self._running = True
        self._socket_thread = threading.Thread(target=self._socket_loop, daemon=True)
        self._socket_thread.start()
        logger.info("Socket Mode started")
    
    def stop_socket_mode(self):
        self._running = False
        if self._socket_thread:
            self._socket_thread.join(timeout=5)
        logger.info("Socket Mode stopped")
    
    def _socket_loop(self):
        """Socket Mode event loop."""
        # Get initial connection info
        conn_info = self.api_call('apps.connections.open', app_token=self.app_token)
        websocket_url = conn_info.get('url')
        
        if not websocket_url:
            logger.error("Failed to get websocket URL")
            return
        
        import websocket
        
        def on_message(ws, message):
            try:
                data = json.loads(message)
                if data.get('type') == 'events_api':
                    event = data.get('payload', {}).get('event', {})
                    self.handle_event(event)
                    # Acknowledge
                    ws.send(json.dumps({'envelope_id': data.get('envelope_id')}))
                elif data.get('type') == 'hello':
                    logger.debug("Socket Mode connected")
            except Exception as e:
                logger.error(f"Socket message error: {e}")
        
        def on_error(ws, error):
            logger.error(f"Socket error: {error}")
        
        def on_close(ws, close_status_code, close_msg):
            logger.info(f"Socket closed: {close_status_code} - {close_msg}")
            if self._running:
                time.sleep(5)
                self._socket_loop()  # Reconnect
        
        ws = websocket.WebSocketApp(
            websocket_url,
            on_message=on_message,
            on_error=on_error,
            on_close=on_close
        )
        
        ws.run_forever()
    
    # ==================== Webhook Handling ====================
    
    def handle_webhook(self, timestamp: str, signature: str, body: bytes) -> List[Any]:
        """Handle incoming webhook from Slack."""
        if not self.verify_request(timestamp, signature, body):
            raise ValueError("Invalid Slack signature")
        
        payload = json.loads(body)
        
        # Handle URL verification
        if payload.get('type') == 'url_verification':
            return {'challenge': payload['challenge']}
        
        # Handle event callbacks
        if payload.get('type') == 'event_callback':
            event = payload.get('event', {})
            return self.handle_event(event)
        
        # Handle slash commands
        if 'command' in payload:
            return self.handle_command(payload)
        
        # Handle slash commands via payload
        if 'payload' in payload:
            inner = json.loads(payload['payload'])
            if 'actions' in inner:
                return self.handle_block_actions(inner)
            if inner.get('type') == 'view_submission':
                return self.handle_view_submission(inner)
            if inner.get('type') == 'shortcut':
                return self.handle_shortcut(inner)
        
        return []
    
    # ==================== File Operations ====================
    
    def upload_file(self, channels: List[str], file_path: str, 
                   title: str = None, initial_comment: str = None,
                   thread_ts: str = None) -> Dict:
        """Upload file to Slack."""
        url = f"{self.base_url}/files.upload"
        
        with open(file_path, 'rb') as f:
            files = {'file': (os.path.basename(file_path), f)}
            data = {'channels': ','.join(channels)}
            if title:
                data['title'] = title
            if initial_comment:
                data['initial_comment'] = initial_comment
            if thread_ts:
                data['thread_ts'] = thread_ts
            
            headers = {'Authorization': f'Bearer {self.bot_token}'}
            response = requests.post(url, files=files, data=data, headers=headers)
            response.raise_for_status()
            return response.json()
    
    def upload_file_content(self, channels: List[str], content: bytes,
                           filename: str, title: str = None,
                           initial_comment: str = None) -> Dict:
        """Upload file from bytes."""
        url = f"{self.base_url}/files.upload"
        
        files = {'file': (filename, content)}
        data = {'channels': ','.join(channels)}
        if title:
            data['title'] = title
        
        headers = {'Authorization': f'Bearer {self.bot_token}'}
        response = requests.post(url, files=files, data=data, headers=headers)
        response.raise_for_status()
        return response.json()
    
    # ==================== Search ====================
    
    def search_messages(self, query: str, count: int = 20) -> List[SlackMessage]:
        data = self.api_call('search.messages', query=query, count=count)
        messages = []
        for m in data.get('messages', {}).get('matches', []):
            messages.append(self._parse_message(m))
        return messages
    
    def search_files(self, query: str, count: int = 20) -> List[Dict]:
        data = self.api_call('search.files', query=query, count=count)
        return data.get('files', {}).get('matches', [])
    
    # ==================== Rate Limiting ====================
    
    def _check_rate_limit(self, endpoint: str) -> bool:
        with self._rate_limit_lock:
            if endpoint in self._rate_limits:
                if datetime.now() < self._rate_limits[endpoint]:
                    return False
            return True
    
    def _set_rate_limit(self, endpoint: str, seconds: int):
        with self._rate_limit_lock:
            self._rate_limits[endpoint] = datetime.now() + timedelta(seconds=seconds)
    
    # ==================== Webhook/Event Subscription ====================
    
    def register_event_callback(self, event_type: str, callback: Callable):
        """Register event callback for event types."""
        self.event_handlers[event_type].append(callback)
    
    def start_event_listener(self, port: int = 3000, path: str = "/slack/events"):
        """Start Flask server to receive Slack events."""
        from flask import Flask, request, jsonify
        
        app = Flask(__name__)
        
        @app.route(path, methods=['POST'])
        def events():
            timestamp = request.headers.get('X-Slack-Request-Timestamp', '')
            signature = request.headers.get('X-Slack-Signature', '')
            body = request.get_data()
            
            if not self.verify_request(timestamp, signature, body):
                return jsonify({'error': 'Invalid signature'}), 400
            
            results = self.handle_webhook(request.headers.get('X-Slack-Request-Timestamp', ''),
                                         request.headers.get('X-Slack-Signature', ''),
                                         body)
            
            return jsonify({'status': 'ok'})
        
        app.run(host='0.0.0.0', port=port)
    
    # ==================== Security Finding Notifications ====================
    
    def send_finding_alert(self, channel: str, finding: Dict, 
                          thread_ts: str = None) -> Dict:
        """Send security finding alert to channel."""
        severity = finding.get('severity', 'medium').lower()
        color_map = {
            'critical': '#FF0000',
            'high': '#FF8C00',
            'medium': '#FFD700',
            'low': '#32CD32',
            'info': '#1E90FF'
        }
        
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"🔒 Security Finding: {finding.get('severity', 'Unknown').upper()}"
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Rule:*\n{finding.get('rule_name', 'Unknown')}"},
                    {"type": "mrkdwn", "text": f"*Severity:*\n{finding.get('severity', 'Unknown').upper()}"},
                    {"type": "mrkdwn", "text": f"*Category:*\n{finding.get('category', 'Unknown')}"},
                    {"type": "mrkdwn", "text": f"*Scanner:*\n{finding.get('scanner', 'Unknown')}"}
                ]
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*File:*\n{finding.get('file_path', 'N/A')}"},
                    {"type": "mrkdwn", "text": f"*Line:*\n{finding.get('line_number', 'N/A')}"},
                    {"type": "mrkdwn", "text": f"*Commit:*\n{finding.get('commit_sha', 'N/A')[:12]}"},
                    {"type": "mrkdwn", "text": f"*Rule ID:*\n{finding.get('rule_id', 'N/A')}"}
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Evidence:*\n```{finding.get('evidence_redacted', 'N/A')}```"
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Remediation:*\n{finding.get('remediation', 'Review and remediate the finding.')}"
                }
            },
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": f"Finding ID: {finding.get('finding_id', 'N/A')} | First seen: {finding.get('first_seen_at', 'N/A')}"}
                ]
            }
        ]
        
        if finding.get('remediation'):
            blocks.append({
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "View Details"},
                        "style": "primary",
                        "value": finding.get('finding_id', ''),
                        "action_id": "view_finding_details"
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Acknowledge"},
                        "style": "default",
                        "value": finding.get('finding_id', ''),
                        "action_id": "acknowledge_finding"
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Create Ticket"},
                        "style": "default",
                        "value": finding.get('finding_id', ''),
                        "action_id": "create_ticket"
                    }
                ]
            })
        
        return self.send_message(
            channel=channel,
            text=f"Security Finding: {finding.get('rule_name', 'Unknown')}",
            blocks=blocks,
            thread_ts=thread_ts
        )
    
    def send_scan_summary(self, channel: str, summary: Dict) -> Dict:
        """Send scan completion summary."""
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": "📊 Scan Complete"
                }
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Repository:*\n{summary.get('repo', 'N/A')}"},
                    {"type": "mrkdwn", "text": f"*Branch:*\n{summary.get('branch', 'N/A')}"},
                    {"type": "mrkdwn", "text": f"*Commit:*\n{summary.get('commit_sha', 'N/A')[:12]}"},
                    {"type": "mrkdwn", "text": f"*Duration:*\n{summary.get('duration', 'N/A')}s"}
                ]
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Total Findings:*\n{summary.get('total_findings', 0)}"},
                    {"type": "mrkdwn", "text": f"*Critical:*\n{summary.get('critical', 0)}"},
                    {"type": "mrkdwn", "text": f"*High:*\n{summary.get('high', 0)}"},
                    {"type": "mrkdwn", "text": f"*Medium:*\n{summary.get('medium', 0)}"},
                    {"type": "mrkdwn", "text": f"*Low:*\n{summary.get('low', 0)}"},
                    {"type": "mrkdwn", "text": f"*Info:*\n{summary.get('info', 0)}"}
                ]
            }
        ]
        
        return self.send_message(channel=channel, blocks=blocks)


def create_slack_integration(config: SlackConfig) -> SlackIntegration:
    return SlackIntegration(config)