#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Нормализация системных отчётов для единообразного отображения в UI.
Поддерживает формат bitrix24_system_audit_pro.sh v3.0
"""


def _get_nested(data, *keys, default=None):
    current = data
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


def _firewall_status(data):
    fw = _get_nested(data, 'security', 'firewall', default={})
    if _get_nested(fw, 'ufw', 'status') == 'ACTIVE':
        return 'ACTIVE', 'UFW'
    if _get_nested(fw, 'firewalld', 'status') == 'ACTIVE':
        return 'ACTIVE', 'firewalld'
    ipt = _get_nested(fw, 'iptables', 'status', default='')
    if ipt and ipt not in ('NOT_CONFIGURED', 'DEFAULT_POLICY_ONLY'):
        return 'ACTIVE', 'iptables'
    if ipt == 'DEFAULT_POLICY_ONLY':
        return 'PARTIAL', 'iptables (default policy only)'
    return 'INACTIVE', 'Not configured'


def _fail2ban_status(data):
    return _get_nested(data, 'security', 'intrusion_prevention', 'fail2ban', 'status', default='N/A')


def _php_info(data):
    php = _get_nested(data, 'software', 'programming', 'php', default={})
    if not php:
        php = _get_nested(data, 'software', 'php', default={})
    return {
        'version': php.get('version', 'N/A'),
        'status': php.get('status', 'N/A'),
        'modules': php.get('critical_modules', php.get('modules', 'N/A')),
    }


def _mysql_info(data):
    mysql = _get_nested(data, 'software', 'databases', 'mysql', default={})
    if not mysql:
        mysql = _get_nested(data, 'software', 'mysql', default={})
    return {
        'version': mysql.get('version', 'N/A'),
        'status': mysql.get('status', 'N/A'),
        'type': mysql.get('type', 'Unknown'),
        'service': mysql.get('service_status', 'N/A'),
    }


def _web_server_info(data):
    ws = _get_nested(data, 'software', 'web_servers', default={})
    nginx = _get_nested(ws, 'nginx', default={})
    apache = _get_nested(ws, 'apache', default={})

    if nginx.get('status') not in (None, 'NOT_FOUND', 'NOT_INSTALLED'):
        return {'name': 'Nginx', 'version': nginx.get('version', 'N/A'), 'status': nginx.get('status', 'N/A')}
    if apache.get('status') not in (None, 'NOT_FOUND', 'NOT_INSTALLED'):
        return {'name': 'Apache', 'version': apache.get('version', 'N/A'), 'status': apache.get('status', 'N/A')}
    return {'name': 'Not Found', 'version': 'N/A', 'status': 'NOT_FOUND'}


def _cpu_info(data):
    hw = data.get('hardware', {})
    cpu = hw.get('cpu', {})
    if cpu:
        return {
            'model': cpu.get('model', 'N/A'),
            'cores': cpu.get('cores', 'N/A'),
            'frequency': cpu.get('frequency_mhz', 'N/A'),
            'status': cpu.get('status', 'N/A'),
        }
    return {
        'model': hw.get('cpu_model', 'N/A'),
        'cores': hw.get('cpu_cores', 'N/A'),
        'frequency': hw.get('cpu_frequency', 'N/A'),
        'status': hw.get('cpu_status', 'N/A'),
    }


def _memory_info(data):
    hw = data.get('hardware', {})
    mem = hw.get('memory', {})
    if mem:
        return {
            'total_gb': mem.get('total_gb', 'N/A'),
            'used_gb': mem.get('used_gb', 'N/A'),
            'free_gb': mem.get('free_gb', 'N/A'),
            'usage_percent': mem.get('usage_percent', 'N/A'),
            'status': mem.get('status', 'N/A'),
        }
    return {
        'total_gb': hw.get('ram_total_gb', 'N/A'),
        'used_gb': hw.get('ram_used_gb', 'N/A'),
        'free_gb': hw.get('ram_free_gb', 'N/A'),
        'usage_percent': _get_nested(data, 'performance', 'memory_usage_percent', default='N/A'),
        'status': hw.get('ram_status', 'N/A'),
    }


def _load_average(data):
    perf = data.get('performance', {})
    load = perf.get('load_average', {})
    if isinstance(load, dict):
        return f"{load.get('1min', '?')} / {load.get('5min', '?')} / {load.get('15min', '?')}"
    return str(load) if load else 'N/A'


def _port_status(data, port):
    ports = _get_nested(data, 'network', 'ports', default={})
    if str(port) in ports:
        return ports[str(port)]
    legacy_key = f'https_port_{port}' if port == 443 else f'http_port_{port}'
    return _get_nested(data, 'network', legacy_key, default='N/A')


def parse_system_report(raw_data):
    """Преобразует сырой JSON отчёта в структуру для шаблонов."""
    if not raw_data:
        return {}

    fw_status, fw_type = _firewall_status(raw_data)

    return {
        'report_info': raw_data.get('report_info', {}),
        'system_info': raw_data.get('system_info', {}),
        'cpu': _cpu_info(raw_data),
        'memory': _memory_info(raw_data),
        'storage': _get_nested(raw_data, 'hardware', 'storage', default={}),
        'performance': {
            'load_average': _load_average(raw_data),
            'memory_usage_percent': _get_nested(raw_data, 'performance', 'memory_usage_percent', default='N/A'),
            'swap_usage_percent': _get_nested(raw_data, 'performance', 'swap_usage_percent', default='N/A'),
        },
        'security': {
            'fail2ban': _fail2ban_status(raw_data),
            'fail2ban_jails': _get_nested(raw_data, 'security', 'intrusion_prevention', 'fail2ban', 'active_jails', default=''),
            'firewall': fw_status,
            'firewall_type': fw_type,
            'selinux': _get_nested(raw_data, 'security', 'selinux', default={}),
            'ssh': _get_nested(raw_data, 'security', 'ssh', default={}),
        },
        'network': {
            'interfaces': _get_nested(raw_data, 'network', 'interfaces', default='N/A'),
            'internal_ip': _get_nested(raw_data, 'network', 'internal_ip', default='N/A'),
            'external_ip': _get_nested(raw_data, 'network', 'external_ip', default='N/A'),
            'ports': _get_nested(raw_data, 'network', 'ports', default={}),
            'https': _port_status(raw_data, 443),
            'http': _port_status(raw_data, 80),
            'ssh': _port_status(raw_data, 22),
            'mysql': _port_status(raw_data, 3306),
        },
        'software': {
            'php': _php_info(raw_data),
            'mysql': _mysql_info(raw_data),
            'web_server': _web_server_info(raw_data),
        },
        'bitrix': raw_data.get('bitrix_environment', {}),
        'services': raw_data.get('services', {}),
        'summary': raw_data.get('summary', {}),
        'recommendations': _get_nested(raw_data, 'summary', 'recommendations', default=[]),
    }
