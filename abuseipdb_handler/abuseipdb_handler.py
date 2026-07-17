#!/usr/bin/env python3
#
#  IRIS AbuseIPDB Module
#  Módulo para enriquecer IOCs com dados do AbuseIPDB
#

import traceback
import requests
import json
from jinja2 import Template

# utils
import operator

import iris_interface.IrisInterfaceStatus as InterfaceStatus
from app.datamgmt.manage.manage_attribute_db import add_tab_attribute_field

class AbuseIPDBHandler(object):
    def __init__(self, mod_config, server_config, logger):
        self.mod_config = mod_config
        self.server_config = server_config
        self.log = logger
        self.api_key = self.mod_config.get('abuseipdb_api_key')
        self.base_url = "https://api.abuseipdb.com/api/v2"
        
        # Configuração de proxy se disponível
        self.proxies = {}
        if self.server_config.get('http_proxy'):
            self.proxies['http'] = self.server_config.get('HTTP_PROXY')
        if self.server_config.get('https_proxy'):
            self.proxies['https'] = self.server_config.get('HTTPS_PROXY')

    def _query_abuseipdb(self, ip_address):
        """
        Consulta a API do AbuseIPDB para um endereço IP
        
        :param ip_address: String com o endereço IP
        :return: Dict com a resposta da API ou None em caso de erro
        """
        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        
        params = {
            'ipAddress': ip_address,
            'maxAgeInDays': self.mod_config.get('abuseipdb_max_age_days', 90),
            'verbose': True
        }
        
        try:
            response = requests.get(
                f"{self.base_url}/check",
                headers=headers,
                params=params,
                proxies=self.proxies,
                timeout=30
            )
            
            if response.status_code == 200:
                return response.json()
            else:
                self.log.error(f"Erro na API AbuseIPDB: {response.status_code} - {response.text}")
                return None
                
        except requests.exceptions.RequestException as e:
            self.log.error(f"Erro de requisição para AbuseIPDB: {str(e)}")
            self.log.error(traceback.format_exc())
            return None

    def _extract_ioc_data(self, api_response):
        """
        Extrai os dados relevantes da resposta da API
        
        :param api_response: Resposta da API AbuseIPDB
        :return: Dict com dados extraídos
        """
        data = api_response.get('data', {})
        
        return {
            'ip_address': data.get('ipAddress', ''),
            'abuse_confidence_score': data.get('abuseConfidenceScore', 0),
            'country_code': data.get('countryCode', ''),
            'country_name': data.get('countryName', ''),
            'isp': data.get('isp', ''),
            'domain': data.get('domain', ''),
            'total_reports': data.get('totalReports', 0),
            'num_distinct_users': data.get('numDistinctUsers', 0),
            'last_reported_at': data.get('lastReportedAt', ''),
            'reports': data.get('reports', [])
        }

    def _generate_abuseipdb_report(self, api_response, ip_address):
        """
        Gera um relatório em HTML com os dados do AbuseIPDB
        
        :param api_response: Resposta da API AbuseIPDB
        :param ip_address: Endereço IP consultado
        :return: InterfaceStatus com o HTML renderizado
        """
        if not api_response:
            return InterfaceStatus.I2Error("Sem dados da API AbuseIPDB")
        
        # Template HTML para o relatório
        html_template = """
        <!DOCTYPE html>
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .header { background-color: #f0f0f0; padding: 10px; border-radius: 5px; }
                .score { font-size: 24px; font-weight: bold; }
                .high-risk { color: #d9534f; }
                .medium-risk { color: #f0ad4e; }
                .low-risk { color: #5cb85c; }
                table { border-collapse: collapse; width: 100%; margin-top: 15px; }
                th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                th { background-color: #f2f2f2; }
                .report-item { border-bottom: 1px solid #eee; padding: 5px 0; }
            </style>
        </head>
        <body>
            <div class="header">
                <h2>AbuseIPDB Report - {{ ip_address }}</h2>
                <p>
                    <span class="score 
                        {% if abuse_confidence_score >= 80 %}high-risk
                        {% elif abuse_confidence_score >= 50 %}medium-risk
                        {% else %}low-risk
                        {% endif %}">
                        Abuse Confidence Score: {{ abuse_confidence_score }}%
                    </span>
                </p>
            </div>
            
            <h3>Informações Gerais</h3>
            <table>
                <tr><td><strong>IP Address</strong></td><td>{{ ip_address }}</td></tr>
                <tr><td><strong>Country</strong></td><td>{{ country_name }} ({{ country_code }})</td></tr>
                <tr><td><strong>ISP</strong></td><td>{{ isp }}</td></tr>
                <tr><td><strong>Domain</strong></td><td>{{ domain }}</td></tr>
                <tr><td><strong>Total Reports</strong></td><td>{{ total_reports }}</td></tr>
                <tr><td><strong>Distinct Users</strong></td><td>{{ num_distinct_users }}</td></tr>
                <tr><td><strong>Last Reported At</strong></td><td>{{ last_reported_at }}</td></tr>
            </table>
            
            <h3>Últimos Reports ({{ reports|length }})</h3>
            {% if reports %}
                <div class="report-list">
                {% for report in reports[:20] %}
                    <div class="report-item">
                        <strong>Category:</strong> {{ report.categories|join(', ') }}<br>
                        <strong>Comment:</strong> {{ report.comment or 'N/A' }}<br>
                        <strong>Reported At:</strong> {{ report.reportedAt }}<br>
                        <strong>Reported By:</strong> {{ report.reporterId or 'Anonymous' }}
                    </div>
                {% endfor %}
                </div>
            {% else %}
                <p>Nenhum report disponível</p>
            {% endif %}
        </body>
        </html>
        """
        
        try:
            template = Template(html_template)
            
            # Extrai dados da resposta
            data = self._extract_ioc_data(api_response)
            data['ip_address'] = ip_address
            
            rendered = template.render(**data)
            return InterfaceStatus.I2Success(data=rendered)
            
        except Exception as e:
            self.log.error(f"Erro ao gerar relatório HTML: {str(e)}")
            self.log.error(traceback.format_exc())
            return InterfaceStatus.I2Error(str(e))

    def handle_ip(self, ioc):
        """
        Manipula um IOC do tipo IP e adiciona dados do AbuseIPDB
        
        :param ioc: Instância do IOC
        :return: InterfaceStatus
        """
        if not self.api_key:
            self.log.error("API Key do AbuseIPDB não configurada")
            return InterfaceStatus.I2Error("API Key do AbuseIPDB não configurada")
        
        ip_value = ioc.ioc_value
        self.log.info(f"Consultando AbuseIPDB para IP: {ip_value}")
        
        # Consulta a API
        api_response = self._query_abuseipdb(ip_value)
        
        if not api_response:
            self.log.error(f"Falha ao consultar AbuseIPDB para IP {ip_value}")
            return InterfaceStatus.I2Error(f"Falha ao consultar AbuseIPDB para IP {ip_value}")
        
        # Verifica se o IP foi reportado
        data = api_response.get('data', {})
        abuse_confidence_score = data.get('abuseConfidenceScore', 0)
        
        # Adiciona tags baseadas no score
        if abuse_confidence_score >= 80:
            ioc.ioc_tags = f"{ioc.ioc_tags},AbuseIPDB:HighRisk"
        elif abuse_confidence_score >= 50:
            ioc.ioc_tags = f"{ioc.ioc_tags},AbuseIPDB:MediumRisk"
        elif abuse_confidence_score > 0:
            ioc.ioc_tags = f"{ioc.ioc_tags},AbuseIPDB:LowRisk"
        
        # Adiciona informações como atributos adicionais (opcional)
        if self.mod_config.get('abuseipdb_add_as_attribute', True):
            self.log.info("Adicionando relatório AbuseIPDB como atributo ao IOC")
            
            status = self._generate_abuseipdb_report(api_response, ip_value)
            
            if not status.is_success():
                return status
            
            rendered_report = status.get_data()
            
            try:
                add_tab_attribute_field(
                    ioc,
                    tab_name="AbuseIPDB Report",
                    field_name="HTML Report",
                    field_type="html",
                    field_value=rendered_report
                )
                
                # Adiciona também um resumo como atributo de texto
                summary = f"""
                AbuseIPDB Report for {ip_value}:
                - Abuse Confidence Score: {abuse_confidence_score}%
                - Total Reports: {data.get('totalReports', 0)}
                - Country: {data.get('countryName', '')} ({data.get('countryCode', '')})
                - ISP: {data.get('isp', '')}
                - Last Reported: {data.get('lastReportedAt', '')}
                """
                
                add_tab_attribute_field(
                    ioc,
                    tab_name="AbuseIPDB Report",
                    field_name="Summary",
                    field_type="text",
                    field_value=summary
                )
                
            except Exception as e:
                self.log.error(f"Erro ao adicionar atributos: {str(e)}")
                self.log.error(traceback.format_exc())
                return InterfaceStatus.I2Error(str(e))
        
        self.log.info(f"AbuseIPDB enriquecimento concluído para IP {ip_value}")
        return InterfaceStatus.I2Success()

    def handle_domain(self, ioc):
        """
        AbuseIPDB não suporta consulta por domínio.
        Este método retorna erro informando que não é suportado.
        """
        self.log.info("AbuseIPDB não suporta consulta por domínio")
        return InterfaceStatus.I2Error("AbuseIPDB não suporta consulta por domínio")
    
    def handle_filehash(self, ioc):
        """
        AbuseIPDB não suporta consulta por hash.
        Este método retorna erro informando que não é suportado.
        """
        self.log.info("AbuseIPDB não suporta consulta por hash")
        return InterfaceStatus.I2Error("AbuseIPDB não suporta consulta por hash")
    
    def handle_filename(self, ioc):
        """
        AbuseIPDB não suporta consulta por nome de arquivo.
        Este método retorna erro informando que não é suportado.
        """
        self.log.info("AbuseIPDB não suporta consulta por nome de arquivo")
        return InterfaceStatus.I2Error("AbuseIPDB não suporta consulta por nome de arquivo")