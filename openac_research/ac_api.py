"""Client for the AC web UI's JSON API, derived from the device itself.

The TC-AC100 web UI is a single JSON endpoint driven by JavaScript, and every
shape in this module was recorded from the device rather than guessed:

  * login: `POST /` with `{"method":"do","user_management":{"get_encrypt_info":
    null}}` returns `nonce`, then `{"method":"do","login":{...,"password":
    md5(password + ":" + nonce),"encrypt_type":"3"}}` returns `stok`. Every
    later call is `POST /stok=<stok>/ds`.
  * WLAN services live in `apmng_wserv` / table `wlan_serv`, keyed
    `wlan_serv_<serv_id>`, and `serv_id` is allocated by the AC.
  * an add carries only the fields the page's form has, with `serv_id` as an
    **empty string** (it was recorded from the page's own request). Sending the
    extra fields the read view returns is rejected: `central_forward_switch`
    comes back as the string `"nil"`, which the page's validator refuses, and
    `radius_ip` goes through `check_ip_all`.
  * the AP list needs `filter: [{}]`; without it the AC answers `-40209`.
  * a delete takes `filter: [{"serv_id": "<id>"}]`.

Two field meanings matter for CAPWAP, both confirmed against a capture of the
vendor AC pushing to a real AP:

  * `encryption` is the security mode enum (`0` open, `1` WPA/WPA2-PSK, `4`
    WPA2/WPA3-SAE) and it is the byte the private 99 security element carries,
    not a slot identifier. Probing a value outside the enum is silently
    ignored by the AP, which is why an invented index looks like a refusal.
  * `ssidbrd` is the broadcast flag (`1` broadcasts the SSID).

Nothing here is needed to run a controller; it exists so the vendor AC can be
driven for comparison and provisioning. The module does no I/O of its own
beyond `urllib`, and a caller can inject `transport` to keep tests offline.
"""
import hashlib
import time
import json
import urllib.error
import urllib.parse
import urllib.request

WLAN_SERV_TABLE = 'wlan_serv'
AP_LIST_TABLE = 'ap_list'

# Security modes, from the AC's own enum and the bytes the AP accepts.
ENCRYPTION_OPEN = 0
ENCRYPTION_WPA_WPA2_PSK = 1
ENCRYPTION_WPA_ENTERPRISE = 2
ENCRYPTION_WPA2_WPA3_SAE = 4

# Broadcast the SSID: both services the AC ships with use 1 and are visible.
SSID_BROADCAST = 1

# All radios, as the page sends it for "全部".
BIND_ALL_RADIOS = 771

# The add body is exactly what the page posts; only the fields the form has.
ADD_FIELDS = ('serv_id', 'enable', 'ssid', 'ssid_code_type', 'desc', 'isolate',
              'ssidbrd', 'encryption', 'bw_ctrl_enable', 'bw_ctrl_mode',
              'up_limit', 'down_limit', 'auto_bind', 'default_bind_freq',
              'default_bind_vlan', 'mlo_switch', 'bind_vlan_type')

SECURITY_FIELDS = ('auth', 'cipher', 'key', 'key_update_intv')


class AcApiError(Exception):
    """The AC refused a call, or answered something unusable."""

    def __init__(self, message, error_code=None):
        Exception.__init__(self, message)
        self.error_code = error_code


def wlan_service_payload(ssid, *, encryption=ENCRYPTION_OPEN, key='',
                         auth=3, cipher=2, key_update_interval=86400,
                         desc='', bind_freq=BIND_ALL_RADIOS, vlan=0,
                         broadcast=SSID_BROADCAST, isolate=0, enable='on',
                         auto_bind='on', radius_ip='', radius_port='1812',
                         radius_acct_port='0', radius_pwd=''):
    """Build the para block an add uses, in the page's own field order.

    Open networks carry no security fields at all, which is what the page
    sends when the security selector is left at "关闭安全选项".
    """
    if isinstance(ssid, bytes):
        ssid = ssid.decode('utf-8')
    ssid = str(ssid)
    if not 1 <= len(ssid.encode('utf-8')) <= 32:
        raise ValueError('SSID must be one to 32 bytes')
    para = {
        'serv_id': '',
        'enable': enable,
        'ssid': ssid,
        'ssid_code_type': '1',
        'desc': desc,
        'isolate': str(int(isolate)),
        'ssidbrd': str(int(broadcast)),
        'encryption': str(int(encryption)),
        'bw_ctrl_enable': '0',
        'bw_ctrl_mode': '1',
        'up_limit': '128',
        'down_limit': '128',
        'auto_bind': auto_bind,
        'default_bind_freq': str(int(bind_freq)),
        'default_bind_vlan': str(int(vlan)),
        'mlo_switch': '0',
        'bind_vlan_type': 'single_vlan',
    }
    if encryption == ENCRYPTION_WPA_ENTERPRISE:
        # 802.1X carries the RADIUS server instead of a key, but the AC still
        # wants `key_update_intv`, which belongs to the shared-key modes; the
        # add is refused without it. `key` itself must stay out.
        if not radius_ip:
            raise ValueError('enterprise security needs a RADIUS address')
        if isinstance(radius_pwd, bytes):
            radius_pwd = radius_pwd.decode('utf-8')
        para['auth'] = str(int(auth))
        para['cipher'] = str(int(cipher))
        para['key_update_intv'] = str(int(key_update_interval))
        para['radius_ip'] = str(radius_ip)
        para['radius_port'] = str(radius_port)
        para['radius_acct_port'] = str(radius_acct_port)
        para['radius_pwd'] = radius_pwd
        return para
    if encryption != ENCRYPTION_OPEN:
        if encryption not in (ENCRYPTION_WPA_WPA2_PSK, ENCRYPTION_WPA2_WPA3_SAE):
            raise ValueError('encryption must be 0, 1, 2 or 4')
        if isinstance(key, bytes):
            key = key.decode('utf-8')
        if not 8 <= len(key) <= 63:
            raise ValueError('PSK must be eight to 63 characters')
        para['auth'] = str(int(auth))
        para['cipher'] = str(int(cipher))
        para['key'] = key
        para['key_update_intv'] = str(int(key_update_interval))
        para['priv_key'] = '1'
        para['ppsk_group'] = '-1'
    return para


def parse_services(answer):
    """Turn a `wlan_serv` read into `{serv_id: fields}`."""
    rows = answer.get('apmng_wserv', {}).get(WLAN_SERV_TABLE)
    if rows is None:
        raise AcApiError('no %s in the answer' % WLAN_SERV_TABLE,
                         answer.get('error_code'))
    services = {}
    for entry in rows:
        for _name, fields in entry.items():
            services[str(fields.get('serv_id'))] = fields
    return services


def parse_auth_users(answer):
    """Flatten the `userlist` rows, keeping the instance index."""
    rows = (answer.get('authentication') or {}).get(USER_LIST_TABLE) or []
    users = {}
    for row in rows:
        for name, data in row.items():
            users[name.rsplit('_', 1)[-1]] = dict(data, name=name)
    return users


def parse_radius_servers(answer):
    """Flatten the `radius_list` rows, keeping the instance index."""
    rows = (answer.get('authentication') or {}).get(RADIUS_TABLE) or []
    servers = {}
    for row in rows:
        for name, data in row.items():
            servers[name.rsplit('_', 1)[-1]] = dict(data, name=name)
    return servers


def parse_access_points(answer):
    """Turn an `ap_list` read into `{mac: fields}`.

    MACs are normalised to the colon form used everywhere else, and each
    `rf_entry` gets a numeric client count and an unescaped channel load (the AC
    writes it doubly escaped, as `23%25`).
    """
    rows = answer.get('apmng_status', {}).get(AP_LIST_TABLE)
    if rows is None:
        raise AcApiError('no %s in the answer' % AP_LIST_TABLE,
                         answer.get('error_code'))
    found = {}
    for entry in rows:
        for _name, fields in entry.items():
            radios = []
            for radio in fields.get('rf_entry') or []:
                radios.append(dict(radio,
                                   rf_client_num=_int(radio.get('rf_client_num')),
                                   channel_load=urllib.parse.unquote(
                                       str(radio.get('channel_load') or '')) or None))
            if radios:
                fields = dict(fields, rf_entry=radios)
            found[_mac(fields.get('mac'))] = fields
    return found


CLIENT_TABLE = 'client_list'

# Roaming is one global object, not a table, and only these fields are writable
# from the AC's own page. The recorded `set` carries exactly these ten.
ROAM_NAME = 'roam'
BAND_NAV_NAME = 'settings'
BAND_NAV_WRITABLE = ('enable', '5g_threshold', 'dif_threshold', 'max_fail_num')
PORTAL_NAME = 'portal_para'
PORTAL_OBJECT = 'portal'
PORTAL_WRITABLE = ('portal_port', 'portal_https_port', 'https_enable',
                   'sso_enable', 'sso_type', 'age_enable', 'age_time',
                   'escape_enable', 'escape_interval', 'escape_strategy',
                   'dns_upd_intv', 'cmcc_port', 'cmcc_portal_port')
USER_LIST_TABLE = 'userlist'
MAC_USER = 'mac_user'
MAC_USER_DEFAULTS = {'action': 'add', 'password': '', 'expire_time': '',
                     'allow_auth_time': '0', 'free_time': '0',
                     'mac_bind_type': 'none', 'mac': '', 'allow_user': '1',
                     'up_limit': '0', 'down_limit': '0', 'telephone': '',
                     'note': '', 'enable': 'on'}
RADIUS_TABLE = 'radius_list'
RADIUS_DEFAULTS = {'auth_port': '1812', 'account_port': '0',
                   'retry_count': '3', 'retry_interval': '3',
                   'nas_identifier': '', 'nas_ip': '',
                   'radius_auth_type': 'PAP'}
IGMP_NAME = 'igmp_settings'
IGMP_WRITABLE = ('igmp_snooping_enable', 'igmp_drop_unknown', 'igmp_2g_rate',
                 'igmp_5g_rate', 'igmp_query_interval', 'igmp_max_resp_time')
RATE_NAMES = ('rate_11a', 'rate_11b', 'rate_11g', 'rate_11n', 'rate_11ac', 'rate_11ax')
# The authentication pages, recorded by clicking through the AC's own menu.
# 认证状态 is `auth_session_list`, 无感知认证用户 `nonsense_list`, and MAC认证
# and MAC黑白名单 are two views of `mac_auth_list` with a shared global object.
MAC_AUTH_NAME = 'macauth'
MAC_AUTH_MODES = ('ssid', 'vlan')
MAC_AUTH_TABLE = 'mac_auth_list'
FREE_AUTH_TABLE = 'free_auth_list'
JUMP_PAGE_TABLE = 'jump_page_list'
PORTAL_AUTH_TABLE = 'portal_auth_list'
SERVER_GROUP_TABLE = 'server_group_list'
AUTH_SESSION_TABLE = 'auth_session_list'
NONSENSE_TABLE = 'nonsense_list'
# 组合认证 asks for every enable flag in one filter; without a filter the AC
# answers -40209 for `portal_auth_list`.
PORTAL_AUTH_FLAGS = ('web_enable', 'onekey_enable', 'wechat_enable',
                     'wechatv2_enable', 'sms_enable', 'qrcode_enable')
PORTAL_AUTH_SUBTYPES = ('cloud_portal_enable', 'remote_enable', 'cmcc_enable')
BALANCE_NAME = 'settings'
BALANCE_WRITABLE = ('enable', 'mode', 'usr_threshold', 'rssi_threshold',
                    'dif_threshold', 'max_fail_num')
MODE_NAME = 'wireless_network_mode'
ROAM_WRITABLE = ('11k_switch', '11v_switch', '11r_switch',
                 'rssi_trigger_threshold_high_performance',
                 '2g_roaming_threshold_type', '2g_rssi_trigger_threshold',
                 '2g_low_rssi_kick', '5g_roaming_threshold_type',
                 '5g_rssi_trigger_threshold', '5g_low_rssi_kick')


def _mac(text):
    """The AC writes `50-88-11-69-DC-2C`; the wire and our tables use colons."""
    return ':'.join(part.lower() for part in str(text or '').split('-')) or None


def _dashed_mac(text):
    """The same address back in the AC's own form, for a write."""
    return '-'.join(part.upper() for part in str(text or '').replace(':', '-').split('-'))


def _added_id(answer, module, table):
    """The id the AC gives a newly added row, from `{"<table>_<n>": ...}`."""
    names = answer.get(module, {}).get('name') or []
    for name in names:
        if str(name).startswith(table + '_'):
            return str(name).rsplit('_', 1)[-1]
    raise AcApiError('the add answer carries no instance name',
                     answer.get('error_code'))


def _row_fields(answer, module, table):
    """The fields of every row in a table answer, whatever its nesting.

    A read returns one `{<table>_<n>: {...}}` object per row, but a single-row
    answer sometimes collapses into a bare object, so both are flattened here.
    """
    rows = answer.get(module, {}).get(table)
    if rows is None:
        raise AcApiError('no %s in the answer' % table, answer.get('error_code'))
    if isinstance(rows, dict):
        rows = [rows]
    fields = []
    for entry in rows:
        if isinstance(entry, dict) and len(entry) == 1 and \
                isinstance(next(iter(entry.values())), dict):
            fields.append(next(iter(entry.values())))
        else:
            fields.append(entry)
    return fields


def _table_rows(api, table, size=64):
    """Every row of one `authentication` table, flattened and unescaped."""
    answer = api.call({'method': 'get', 'authentication': {
        'table': table, 'para': {'start': 0, 'end': size}}})
    rows = []
    for fields in _row_fields(answer, 'authentication', table):
        rows.append({key: (urllib.parse.unquote(value)
                           if isinstance(value, str) and '%' in value else value)
                     for key, value in fields.items() if not key.startswith('.')})
    return rows


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_clients(answer):
    """Turn a `client_list` read into a list of flat client records.

    Each row nests one `rf_entry` per radio, so frequency, RSSI and negotiated
    rate are lifted out of the first entry and the full set is kept as `radios`;
    the AC's own page shows one row per client the same way. Text fields arrive
    percent-encoded (`TL-7AP5100HC-PoE%2fDC...`), so they are decoded here.
    """
    rows = answer.get('apmng_client', {}).get(CLIENT_TABLE)
    if rows is None:
        raise AcApiError('no %s in the answer' % CLIENT_TABLE,
                         answer.get('error_code'))
    found = []
    for entry in rows:
        for _name, fields in entry.items():
            radios = []
            for radio in fields.get('rf_entry') or []:
                radios.append(dict(freq_name=radio.get('freq_name'),
                                   rssi=_int(radio.get('rssi')),
                                   nego_rate=_int(radio.get('nego_rate'))))
            first = radios[0] if radios else {}
            found.append(dict(mac=_mac(fields.get('mac')), ip=fields.get('ip'),
                              ssid=urllib.parse.unquote(str(fields.get('ssid') or '')) or None,
                              ap_name=urllib.parse.unquote(str(fields.get('ap_name') or '')) or None,
                              entry_id=fields.get('entry_id'),
                              vlan_id=_int(fields.get('vlan_id')),
                              freq_name=first.get('freq_name'),
                              rssi=first.get('rssi'),
                              nego_rate=first.get('nego_rate'),
                              radios=radios))
    return found


class AcApi:
    """One AC's JSON API, with the session cookie it expects."""

    def __init__(self, host='192.168.99.253', username='admin', password='',
                 transport=None, timeout=15):
        self.host = host
        self.username = username
        self.password = password
        self.timeout = timeout
        self.stok = None
        self.error_code = None
        self._transport = transport or self._http_transport

    # --- transport ------------------------------------------------------

    def _http_transport(self, path, payload):
        request = urllib.request.Request(
            'http://%s%s' % (self.host, path), data=json.dumps(payload).encode(),
            headers={'Content-Type': 'application/json',
                     'Accept': 'application/json',
                     'Referer': 'http://%s/login.htm' % self.host})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as error:
            # The AC answers a bad password with 401 and a JSON body, so the
            # body still has to be read.
            return error.read().decode('utf-8', 'replace')

    def _post(self, path, payload):
        text = self._transport(path, payload)
        try:
            return json.loads(text)
        except ValueError:
            raise AcApiError('the AC did not answer with JSON')

    # --- session --------------------------------------------------------

    def login(self):
        info = self._post('/', {'method': 'do',
                                'user_management': {'get_encrypt_info': None}})
        nonce = info.get('nonce')
        if not nonce:
            raise AcApiError('no nonce in the login answer',
                             info.get('error_code'))
        digest = hashlib.md5((self.password + ':' + nonce).encode()).hexdigest()
        answer = self._post('/', {'method': 'do', 'login': {
            'username': self.username, 'password': digest, 'encrypt_type': '3'}})
        stok = answer.get('stok')
        if not stok:
            raise AcApiError('login refused', answer.get('error_code'))
        self.stok = stok
        return stok

    def call(self, payload):
        """One `.../ds` call; raises on a non-zero error code."""
        if self.stok is None:
            self.login()
        answer = self._post('/stok=%s/ds' % self.stok, payload)
        code = answer.get('error_code')
        self.error_code = code
        if code:
            raise AcApiError('the AC refused the call (error_code %s)' % code, code)
        return answer

    # --- configuration --------------------------------------------------

    def balance_settings(self):
        """The load-balancing configuration, one global object named `settings`.

        Read from the 负载均衡 page: `usr_threshold` clients per radio,
        `rssi_threshold` in dBm, `dif_threshold` as the client-count difference
        that triggers a move, `max_fail_num` and `mode` (`session`).
        """
        rows = self.call({'method': 'get', 'apmng_balance': {'name': BALANCE_NAME}})
        settings = rows.get('apmng_balance', {}).get(BALANCE_NAME)
        if settings is None:
            raise AcApiError('no %s in the answer' % BALANCE_NAME,
                             rows.get('error_code'))
        return settings

    def set_balance_settings(self, **changes):
        """Write the load-balancing configuration, one field at a time.

        Like roaming and band steering, this is a decision the AC makes about a
        client rather than bytes it sends to an AP, so the effect is only ever
        visible as a client moving. Only the fields the page writes are
        accepted; the read also returns statistics that are not writable.
        """
        unknown = sorted(set(changes) - set(BALANCE_WRITABLE))
        if unknown:
            raise ValueError('not writable: %s' % ', '.join(unknown))
        settings = self.balance_settings()
        payload = {key: settings[key] for key in BALANCE_WRITABLE if key in settings}
        for key, value in changes.items():
            payload[key] = value
        self.call({'method': 'set', 'apmng_balance': {BALANCE_NAME: payload}})
        return payload

    def rate_settings(self):
        """The rate table: one entry per PHY, read in one call.

        Each entry carries a mandatory set (`*_base`), a supported set
        (`*_supp`) and a multicast rate (`*_mult`). The sets are encoded - `11n`
        reads back `31`, not a list - so they are passed through as the AC
        returns them.
        """
        rows = self.call({'method': 'get', 'apmng_rate': {'name': list(RATE_NAMES)}})
        settings = rows.get('apmng_rate')
        if not settings:
            raise AcApiError('no apmng_rate in the answer', rows.get('error_code'))
        return {name: settings[name] for name in settings}

    def set_rate_settings(self, **changes):
        """Write one or more PHY entries; each must be a whole entry."""
        unknown = sorted(set(changes) - set(RATE_NAMES))
        if unknown:
            raise ValueError('not a rate entry: %s' % ', '.join(unknown))
        payload = {}
        for name, values in changes.items():
            if not isinstance(values, dict):
                raise ValueError('%s needs the whole entry, not a field' % name)
            payload[name] = dict(values, **{'.name': name, '.type': 'global'})
        self.call({'method': 'set', 'apmng_rate': payload})
        return payload

    def wireless_network_mode(self):
        """The 无线网络模式 object: configured mode, effective mode, and timings.

        `wireless_network_mode` is what the page is set to (0 智能, 1 高性能)
        while `cur_wireless_network_mode` is what is in force right now; the
        roaming block follows the effective one.
        """
        rows = self.call({'method': 'get', 'apmng_roam': {'name': MODE_NAME}})
        settings = rows.get('apmng_roam', {}).get(MODE_NAME)
        if settings is None:
            raise AcApiError('no %s in the answer' % MODE_NAME,
                             rows.get('error_code'))
        return settings

    def roam_settings(self):
        """The roaming configuration, as `apmng_roam` / `name: roam` returns it.

        This is not a table: the AC answers `{"name": "roam"}` with one global
        object, which is why probing `table: roam` looks like an empty table.
        """
        rows = self.call({'method': 'get', 'apmng_roam': {'name': ROAM_NAME}})
        settings = rows.get('apmng_roam', {}).get(ROAM_NAME)
        if settings is None:
            raise AcApiError('no %s in the answer' % ROAM_NAME,
                             rows.get('error_code'))
        return settings

    def set_roam_settings(self, **changes):
        """Write the roaming configuration, one field at a time.

        Only the ten fields the page's own `set` carries are accepted; the rest
        of what the read returns (`stats_interval`, the rate thresholds) is not
        writable from the UI and is left alone.
        """
        unknown = sorted(set(changes) - set(ROAM_WRITABLE))
        if unknown:
            raise ValueError('not writable: %s' % ', '.join(unknown))
        settings = self.roam_settings()
        payload = {key: settings[key] for key in ROAM_WRITABLE}
        for key, value in changes.items():
            payload[key] = value
        self.call({'method': 'set', 'apmng_roam': {ROAM_NAME: payload}})
        return payload

    def save_config(self, timeout=180, poll=2):
        """Commit the running configuration so it survives a reboot.

        The page's 保存配置 button sends `{"method":"do","system":{"save_cfg":
        null}}` and then polls `{"method":"get","system":{"name":
        "save_cfg_status"}}` until `progress` reaches 100. Without this call the
        AC keeps changes only in its running configuration: a reboot discards
        them, which is what made two earlier capture experiments show nothing.
        """
        self.call({'method': 'do', 'system': {'save_cfg': None}})
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            answer = self.call({'method': 'get', 'system': {'name': 'save_cfg_status'}})
            status = (answer.get('system') or {}).get('save_cfg_status') or {}
            last = status
            try:
                progress = int(str(status.get('progress', '0')), 0)
            except ValueError:
                progress = 0
            if progress >= 100:
                return status
            time.sleep(poll)
        return last

    def band_navigation_settings(self):
        """The band-steering page's global object.

        `apmng_band_navigation` name `settings` holds four fields: `enable`, the
        5 GHz client threshold (`5g_threshold`), the difference that triggers a
        move (`dif_threshold`) and `max_fail_num`. The load-balancing object uses
        the same names plus `rssi_threshold` and `mode`, so the two pages share
        their vocabulary but not their object.
        """
        answer = self.call({'method': 'get', 'apmng_band_navigation': {'name': BAND_NAV_NAME}})
        settings = answer.get('apmng_band_navigation', {}).get(BAND_NAV_NAME)
        if settings is None:
            raise AcApiError('the AC returned no %s object' % BAND_NAV_NAME)
        return settings

    def set_band_navigation_settings(self, **changes):
        """Write band steering; the AC validates the ranges itself."""
        unknown = sorted(set(changes) - set(BAND_NAV_WRITABLE))
        if unknown:
            raise ValueError('not writable: %s' % ', '.join(unknown))
        settings = self.band_navigation_settings()
        payload = {key: settings[key] for key in BAND_NAV_WRITABLE if key in settings}
        for key, value in changes.items():
            payload[key] = str(value)
        self.call({'method': 'set', 'apmng_band_navigation': {BAND_NAV_NAME: payload}})
        return payload

    def portal_settings(self):
        """The portal page's global object, `authentication` name `portal_para`.

        The page asks for `portal_para` and the object it holds is named
        `portal`. Its fields are the two portal ports (8080 and 10443), whether
        HTTPS and SSO are on, the SSO type, the idle and escape timers, the CMCC
        ports and the redirect field list.
        """
        answer = self.call({'method': 'get', 'authentication': {'name': PORTAL_NAME}})
        settings = answer.get('authentication', {}).get(PORTAL_NAME)
        if settings is None:
            raise AcApiError('the AC returned no %s object' % PORTAL_NAME)
        return settings

    def set_portal_settings(self, **changes):
        """Write portal settings; the AC validates each value itself."""
        unknown = sorted(set(changes) - set(PORTAL_WRITABLE))
        if unknown:
            raise ValueError('not writable: %s' % ', '.join(unknown))
        settings = self.portal_settings()
        for key, value in changes.items():
            settings[key] = str(value)
        # The read is asked for `portal_para` but the write is keyed `portal`,
        # which is the object's own name, and it takes only the writable fields.
        payload = {key: settings[key] for key in PORTAL_WRITABLE if key in settings}
        self.call({'method': 'set', 'authentication': {PORTAL_OBJECT: payload}})
        return payload

    def auth_users(self, user_type=MAC_USER, limit=64):
        """The user list behind the MAC-authentication page.

        The page asks for `authentication` table `userlist` filtered by
        `user_type`; `mac_user` is the MAC list. A MAC entry keeps its address in
        `username` - the `mac` field stays empty - which is easy to get wrong and
        is why `add_mac_user` writes it there.
        """
        answer = self.call({'method': 'get', 'authentication': {
            'table': USER_LIST_TABLE, 'filter': [{'user_type': user_type}],
            'para': {'start': 0, 'end': limit}}})
        return parse_auth_users(answer)

    def add_mac_user(self, mac, name='', **kwargs):
        """Authorise one MAC address and return its entry id."""
        para = dict(MAC_USER_DEFAULTS)
        # The AC takes the address from `mac` and mirrors it into `username`
        # and `password`; sending only the address in `username` stores nothing.
        para.update({'user_type': MAC_USER, 'mac': mac, 'username': mac,
                     'name': name or mac})
        para.update({key: str(value) for key, value in kwargs.items()})
        answer = self.call({'method': 'add', 'authentication': {
            'table': USER_LIST_TABLE, 'para': para}})
        names = answer.get('authentication', {}).get('name') or []
        if not names:
            raise AcApiError('the add answer carries no instance name')
        return names[0].rsplit('_', 1)[-1]

    def delete_auth_users(self, entry_ids):
        entry_ids = [str(value) for value in entry_ids]
        if not entry_ids:
            return
        self.call({'method': 'delete', 'authentication': {
            'table': USER_LIST_TABLE,
            'filter': [{'entry_id': value} for value in entry_ids]}})

    def radius_servers(self):
        """The RADIUS server list, from the 认证服务器 page's own request.

        The page asks for `authentication` table `radius_list`. Each row is keyed
        `radius_list_<n>` and carries `server_name`, `server_addr`,
        `auth_port`, `account_port`, `share_key`, `retry_count`,
        `retry_interval`, `nas_identifier`, `nas_ip`, `radius_auth_type`, plus a
        `reference` count and `entry_id` that only the read returns.
        """
        answer = self.call({'method': 'get', 'authentication': {
            'table': RADIUS_TABLE, 'para': {'start': 0, 'end': 32}}})
        return parse_radius_servers(answer)

    def add_radius_server(self, server_name, server_addr, share_key, **kwargs):
        """Create one RADIUS server and return its index.

        `server_addr` is a textarea in the page, which is why it is easy to miss
        when filling the form by hand. The page's own defaults are reused, so a
        caller only supplies what it means to change.
        """
        para = dict(RADIUS_DEFAULTS)
        para.update({'server_name': server_name, 'server_addr': server_addr,
                     'share_key': share_key})
        para.update({key: str(value) for key, value in kwargs.items()})
        answer = self.call({'method': 'add', 'authentication': {
            'table': RADIUS_TABLE, 'para': para}})
        names = answer.get('authentication', {}).get('name') or []
        if not names:
            raise AcApiError('the add answer carries no instance name')
        return names[0].rsplit('_', 1)[-1]

    def delete_radius_servers(self, indices):
        indices = [str(value) for value in indices]
        if not indices:
            return
        self.call({'method': 'delete', 'authentication': {
            'table': RADIUS_TABLE,
            'filter': [{'entry_id': value} for value in indices]}})

    def defence_aps(self, module='apmng_dhcp_defense'):
        """One row per AP for a defence page: `ap_list` under the module name.

        `module` is `apmng_dhcp_defense` or `apmng_arpdefend`; the row carries
        the AP's MAC, its id, how many entries are bound to it, and a per-AP
        `enable` that no page on this AC exposes.
        """
        answer = self.call({'method': 'get', module: {
            'table': 'ap_list', 'filter': [{'group_id': ['-1']}],
            'para': {'start': 0, 'end': 32}}})
        rows = answer.get(module, {}).get('ap_list')
        if rows is None:
            raise AcApiError('no ap_list in the answer', answer.get('error_code'))
        found = []
        for entry in rows:
            for _name, fields in entry.items():
                found.append(dict(ap_id=fields.get('ap_id'),
                                  mac=_mac(fields.get('mac')),
                                  model=urllib.parse.unquote(str(fields.get('model') or '')),
                                  bound=_int(fields.get('bind_server_num')
                                             or fields.get('bind_cnt')),
                                  enabled=fields.get('enable')))
        return found

    def dhcp_servers(self):
        """The DHCP server list, `apmng_dhcp_defense` table `dhcp_filter`.

        `addr_type` is `ip` or `mac`; the address lands in `ip` or `mac`. A
        server identified by MAC is also what private 97 carries, which is why
        binding one changes two payloads and not one.
        """
        answer = self.call({'method': 'get', 'apmng_dhcp_defense': {
            'table': 'dhcp_filter', 'para': {'start': 0, 'end': 32}}})
        rows = answer.get('apmng_dhcp_defense', {}).get('dhcp_filter')
        if rows is None:
            raise AcApiError('no dhcp_filter in the answer', answer.get('error_code'))
        found = []
        for entry in rows:
            for _name, fields in entry.items():
                found.append(dict(svr_id=fields.get('svr_id'),
                                  name=urllib.parse.unquote(str(fields.get('name') or '')),
                                  addr_type=fields.get('addr_type'),
                                  ip=fields.get('ip'),
                                  mac=_mac(fields.get('mac')),
                                  bound=fields.get('bind_status')))
        return found

    def arp_bindings(self):
        """The ARP/ND entry list, `apmng_arpdefend` table `usr_bind`."""
        answer = self.call({'method': 'get', 'apmng_arpdefend': {
            'table': 'usr_bind', 'para': {'start': 0, 'end': 32}}})
        rows = answer.get('apmng_arpdefend', {}).get('usr_bind')
        if rows is None:
            raise AcApiError('no usr_bind in the answer', answer.get('error_code'))
        found = []
        for entry in rows:
            for _name, fields in entry.items():
                found.append(dict(arp_id=fields.get('arp_id'),
                                  name=urllib.parse.unquote(str(fields.get('description') or '')),
                                  ip=fields.get('ip'),
                                  mac=_mac(fields.get('mac')),
                                  bound=fields.get('bind_status')))
        return found

    def add_dhcp_server(self, name, address, addr_type='ip'):
        """Add one DHCP server and return its id, as the page's own `add` does."""
        para = {'name': name, 'addr_type': addr_type}
        para['mac' if addr_type == 'mac' else 'ip'] = address
        answer = self.call({'method': 'add', 'apmng_dhcp_defense': {
            'table': 'dhcp_filter', 'para': para}})
        return _added_id(answer, 'apmng_dhcp_defense', 'dhcp_filter')

    def bind_dhcp_servers(self, svr_ids, ap_ids, bind=True):
        """Bind or unbind servers to APs, the write the 绑定 button sends."""
        for svr_id in svr_ids:
            self.call({'method': 'set', 'apmng_dhcp_defense': {
                'table': 'dhcp_filter',
                'filter': [{'svr_id': str(svr_id),
                            'ap_id': [str(value) for value in ap_ids]}],
                'para': {'bind_status': 'bind' if bind else 'unbind'}}})

    def add_arp_binding(self, name, ip, mac):
        """Add one ARP/ND entry and return its id."""
        answer = self.call({'method': 'add', 'apmng_arpdefend': {
            'table': 'usr_bind',
            'para': {'description': name, 'ip': ip, 'mac': _dashed_mac(mac)}}})
        return _added_id(answer, 'apmng_arpdefend', 'usr_bind')

    def bind_arp_bindings(self, arp_ids, ap_ids, bind=True):
        """Bind or unbind ARP/ND entries to APs."""
        for arp_id in arp_ids:
            self.call({'method': 'set', 'apmng_arpdefend': {
                'table': 'usr_bind',
                'filter': [{'arp_id': str(arp_id),
                            'ap_id': [str(value) for value in ap_ids]}],
                'para': {'bind_status': 'bind' if bind else 'unbind'}}})

    def defence_plan(self):
        """What each AP is told about the four defences, keyed by MAC.

        The shape `system_push` wants: for every AP, the DHCP servers bound to
        it, the ARP/ND entries bound to it, and the MAC-addressed servers again
        for private 97. The AC lists the bound entries per AP only by its own
        filters, so this reads the bindings out of the per-AP views.
        """
        plan = {}
        for ap in self.defence_aps():
            servers = self.call({'method': 'get', 'apmng_dhcp_defense': {
                'table': 'dhcp_filter', 'filter': [{'ap_id': [ap['ap_id']]}],
                'para': {'start': 0, 'end': 32}}})
            entries = self.call({'method': 'get', 'apmng_arpdefend': {
                'table': 'usr_bind', 'filter': [{'ap_id': [ap['ap_id']]}],
                'para': {'start': 0, 'end': 32}}})
            bound = [row for row in _row_fields(servers, 'apmng_dhcp_defense', 'dhcp_filter')
                     if row.get('bind_status') == 'bind']
            paired = [row for row in _row_fields(entries, 'apmng_arpdefend', 'usr_bind')
                      if row.get('bind_status') == 'bind']
            plan[ap['mac']] = dict(
                dhcp_servers=[(row.get('addr_type') or 'ip',
                               row.get('mac') if row.get('addr_type') == 'mac'
                               else row.get('ip')) for row in bound],
                dhcpv6_servers=[row.get('mac') for row in bound
                                if row.get('addr_type') == 'mac'],
                arp_entries=[(row.get('ip'), _dashed_mac(row.get('mac')))
                             for row in paired])
        return plan

    def mac_auth_mode(self):
        """The 认证模式 of MAC认证 and MAC黑白名单: `ssid` or `vlan`."""
        answer = self.call({'method': 'get', 'authentication': {'name': MAC_AUTH_NAME}})
        settings = answer.get('authentication', {}).get(MAC_AUTH_NAME)
        if settings is None:
            raise AcApiError('the AC returned no %s object' % MAC_AUTH_NAME)
        return settings.get('auth_mode')

    def set_mac_auth_mode(self, mode):
        """Write that mode; `ssid` and `vlan` both round-trip on this AC."""
        if mode not in MAC_AUTH_MODES:
            raise ValueError('auth_mode is %s' % ' or '.join(MAC_AUTH_MODES))
        self.call({'method': 'set', 'authentication': {MAC_AUTH_NAME: {'auth_mode': mode}}})
        return mode

    def mac_auth_entries(self):
        """The MAC认证 entries, `authentication` table `mac_auth_list`."""
        return _table_rows(self, MAC_AUTH_TABLE)

    def free_auth_policies(self):
        """The 免认证策略 list; six system rows ship enabled on this AC.

        A row is a five-tuple rule (`match_type: quintuple`) with optional
        address, MAC and port ranges, and `flag: system` / `issys: 1` marks the
        rows the AC owns rather than ones a user added.
        """
        return _table_rows(self, FREE_AUTH_TABLE)

    def add_free_auth_policy(self, name, match_type='quintuple', **fields):
        """Add one 免认证策略 row.

        The page's own add carries the form's fields and nothing else, and the
        AC allocates the id (10256 for the first row a user adds, then 10512,
        10768 - steps of 256). `match_type` is `quintuple` or `mac`; a five-tuple
        row takes `src_ip_set` / `dst_ip_set` (address/prefix), `src_port` /
        `dst_port` (`low-high`) and `protocol`, a MAC row takes `src_mac`.
        `enable` is `on` or `off`.
        """
        para = {'name': name, 'match_type': match_type}
        para.update({key: value for key, value in fields.items() if value is not None})
        answer = self.call({'method': 'add', 'authentication': {
            'table': FREE_AUTH_TABLE, 'para': para}})
        return _added_id(answer, 'authentication', FREE_AUTH_TABLE)

    def delete_free_auth_policies(self, names):
        """Delete rows by their `name`; the id does not work as a filter."""
        names = [str(value) for value in names]
        if not names:
            return
        self.call({'method': 'delete', 'authentication': {
            'table': FREE_AUTH_TABLE,
            'filter': [{'name': value} for value in names]}})

    def jump_pages(self):
        """The 跳转页面 list, `authentication` table `jump_page_list`."""
        return _table_rows(self, JUMP_PAGE_TABLE)

    def portal_auth_rules(self):
        """The 组合认证 rules, with the page's own twelve-way filter."""
        answer = self.call({'method': 'get', 'authentication': {
            'table': PORTAL_AUTH_TABLE,
            'filter': [{flag: value} for flag in PORTAL_AUTH_FLAGS
                       for value in ('on', 'off')],
            'para': {'start': 0, 'end': 32}}})
        rows = answer.get('authentication', {}).get(PORTAL_AUTH_TABLE)
        if rows is None:
            raise AcApiError('no %s in the answer' % PORTAL_AUTH_TABLE,
                             answer.get('error_code'))
        return [fields for entry in rows for _name, fields in entry.items()]

    def server_groups(self):
        """The 认证服务器 groups, `authentication` table `server_group_list`."""
        return _table_rows(self, SERVER_GROUP_TABLE)

    def auth_sessions(self):
        """Who is authenticated right now, `authentication` table `auth_session_list`."""
        return _table_rows(self, AUTH_SESSION_TABLE)

    def nonsense_users(self):
        """The 无感知认证 cache: clients remembered after one login."""
        return _table_rows(self, NONSENSE_TABLE)

    def rrm_status(self):
        """The radio tuning job's own status object, `apmng_rrm.rrm_status`.

        It reads `{"status": "7"}` for the whole five minutes a 立即调优 takes on
        this hardware, so it is a flag rather than progress; the values before
        and after a tune have not been seen yet.
        """
        answer = self.call({'method': 'get', 'apmng_rrm': {'name': 'rrm_status'}})
        return answer.get('apmng_rrm', {}).get('rrm_status')

    def start_rrm_tune(self):
        """Press 立即调优: `do` `apmng_rrm.manual_rrm`.

        The page writes the settings back first, then sends this, then polls
        `rrm_status`. It runs about five minutes and moves every AP's channel -
        the one action on this AC that deliberately interrupts the air - so it
        is a separate call rather than part of anything else.
        """
        settings = self.call({'method': 'get', 'apmng_rrm': {'name': 'settings'}})
        payload = {key: value for key, value in
                   settings.get('apmng_rrm', {}).get('settings', {}).items()
                   if not key.startswith('.')}
        self.call({'method': 'set', 'apmng_rrm': {'settings': payload}})
        return self.call({'method': 'do', 'apmng_rrm': {'manual_rrm': {}}})

    def igmp_settings(self):
        """The multicast page's global object, `apmng_wserv.igmp_settings`.

        The page was found by clicking through the AC's own navigation; the
        request it sends is a plain `get` with a name, like `apmng_roam`. The
        fields are `igmp_snooping_enable` (on/off), `igmp_drop_unknown` (0
        forwards, 1 drops), `igmp_2g_rate` and `igmp_5g_rate` in Mbps, and
        `igmp_query_interval` and `igmp_max_resp_time` in seconds.
        """
        answer = self.call({'method': 'get', 'apmng_wserv': {'name': IGMP_NAME}})
        settings = answer.get('apmng_wserv', {}).get(IGMP_NAME)
        if settings is None:
            raise AcApiError('the AC returned no %s object' % IGMP_NAME)
        return settings

    def set_igmp_settings(self, **changes):
        """Write the multicast settings; the AC validates the ranges itself.

        Recording the limits costs a round trip each: 5G at 24 Mbps, an interval
        of 180 and a maximum response time of 30 are all refused with -40209,
        while 11/12 Mbps, 120 and 20 are accepted.
        """
        unknown = sorted(set(changes) - set(IGMP_WRITABLE))
        if unknown:
            raise ValueError('not writable: %s' % ', '.join(unknown))
        settings = self.igmp_settings()
        for key, value in changes.items():
            settings[key] = str(value)
        self.call({'method': 'set', 'apmng_wserv': {IGMP_NAME: settings}})
        return settings

    def wlan_services(self):
        return parse_services(self.call({
            'method': 'get',
            'apmng_wserv': {'table': WLAN_SERV_TABLE,
                            'para': {'start': 0, 'end': 32}}}))

    def access_points(self):
        # Without a filter the AC answers -40209 instead of a list.
        return parse_access_points(self.call({
            'method': 'get',
            'apmng_status': {'table': AP_LIST_TABLE, 'filter': [{}],
                             'para': {'start': 0, 'end': 32}}}))

    def clients(self):
        """The AC's own client list: MAC, IP, SSID, and per-radio RSSI/rate."""
        # `apmng_client` answers with one row per radio association, which is how
        # a dual-band client shows an RSSI per band.
        return parse_clients(self.call({
            'method': 'get',
            'apmng_client': {'table': CLIENT_TABLE, 'filter': [{}],
                             'para': {'start': 0, 'end': 128}}}))

    def add_wlan_service(self, ssid, **kwargs):
        """Create one service and return the serv_id the AC allocated."""
        answer = self.call({'method': 'add', 'apmng_wserv': {
            'table': WLAN_SERV_TABLE,
            'para': wlan_service_payload(ssid, **kwargs)}})
        names = answer.get('apmng_wserv', {}).get('name') or []
        if not names:
            raise AcApiError('the add answer carries no instance name')
        return names[0].rsplit('_', 1)[-1]

    def delete_wlan_services(self, serv_ids):
        ids = [str(value) for value in serv_ids]
        if not ids:
            return
        self.call({'method': 'delete', 'apmng_wserv': {
            'table': WLAN_SERV_TABLE,
            'filter': [{'serv_id': value} for value in ids]}})
