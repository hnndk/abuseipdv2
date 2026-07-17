#!/usr/bin/env python3
#
#
#  IRIS wazuhindexer Source Code
#  Copyright (C) 2023 - SOCFortress
#  info@socfortress.co
#  Created by SOCFortress - 2023-03-06
#
#  License MIT

module_name = "Wazuh-Indexer Analysis Module"
module_description = "Search for IoCs in Wazuh-Indexer. Please see https://github.com/socfortress/iris-wazuhindexer-module/tree/main for more details"
interface_version = 1.1
module_version = 1.0

pipeline_support = False
pipeline_info = {}


module_configuration = [
    {
        "param_name": "abuseipdb_index",
        "param_human_name": "abuseipdb Index",
        "param_description": "Define the abuseipdb indices to use - abuseipdb-*",
        "default": None,
        "mandatory": True,
        "type": "string"
    },
    {
        "param_name": "abuseipdb_field_domain",
        "param_human_name": "abuseipdb Domain Field",
        "param_description": "Define the fields to query",
        "default": "dns_query",
        "mandatory": True,
        "type": "string"
    },
    {
        "param_name": "abuseipdb_field_ip",
        "param_human_name": "abuseipdb IP Field",
        "param_description": "Define the fields to query",
        "default": "dst_ip",
        "mandatory": True,
        "type": "string"
    },
    {
        "param_name": "abuseipdb_size",
        "param_human_name": "Size",
        "param_description": "Define the number of hits per index to return",
        "default": "10",
        "mandatory": True,
        "type": "string"
    },
    {
        "param_name": "abuseipdb_manual_hook_enabled",
        "param_human_name": "Manual triggers on IOCs",
        "param_description": "Set to True to offers possibility to manually triggers the module via the UI",
        "default": True,
        "mandatory": True,
        "type": "bool",
        "section": "Triggers"
    },
    {
        "param_name": "abuseipdb_on_create_hook_enabled",
        "param_human_name": "Triggers automatically on IOC create",
        "param_description": "Set to True to automatically add a abuseipdb insight each time an IOC is created",
        "default": False,
        "mandatory": True,
        "type": "bool",
        "section": "Triggers"
    },
    {
        "param_name": "abuseipdb_on_update_hook_enabled",
        "param_human_name": "Triggers automatically on IOC update",
        "param_description": "Set to True to automatically add a abuseipdb insight each time an IOC is updated",
        "default": False,
        "mandatory": True,
        "type": "bool",
        "section": "Triggers"
    },
    {
        "param_name": "abuseipdb_report_as_attribute",
        "param_human_name": "Add abuseipdb report as new IOC attribute",
        "param_description": "Creates a new attribute on the IOC, base on the abuseipdb report. Attributes are based "
                             "on the templates of this configuration",
        "default": True,
        "mandatory": True,
        "type": "bool",
        "section": "Insights"
    },
    {
        "param_name": "abuseipdb_api_key",
        "param_human_name": "AbuseIPDB API Key",
        "param_description": "Sua chave de API do AbuseIPDB (obtenha em https://www.abuseipdb.com/account/api)",
        "default": None,
        "mandatory": True,
        "type": "sensitive_string"
    },
    {
        "param_name": "abuseipdb_max_age_days",
        "param_human_name": "Max Age Days",
        "param_description": "Idade máxima dos relatórios em dias (padrão: 90)",
        "default": 90,
        "mandatory": False,
        "type": "integer"
    },
    {
        "param_name": "abuseipdb_add_as_attribute",
        "param_human_name": "Add as Attribute",
        "param_description": "Adicionar relatório como atributo no IOC",
        "default": True,
        "mandatory": False,
        "type": "boolean"
    }
    {
        "param_name": "abuseipdb_ioc_report_template",
        "param_human_name": "AbuseIPDB Related IoCs report template",
        "param_description": "AbuseIPDB Related IoCs report template used to add a new custom attribute to the target IOC",
        "default": "<div class=\"row\">\n    <div class=\"col-12\">\n        <div class=\"accordion\">\n            <h2 class=\"text-center\"><a href=\"https://www.socfortress.co/contact_form.html\">SOCFortress Professional Services</a></h2>\n            <h2>Total Number of Hits {{ total_hits }}</h2>\n      <h3>AbuseIPDB raw results</h3>\n\n            <div class=\"card\">\n                <div class=\"card-header collapsed\" id=\"drop_r_abuseipdb\" data-toggle=\"collapse\" data-target=\"#drop_raw_abuseipdb\" aria-expanded=\"false\" aria-controls=\"drop_raw_abuseipdb\" role=\"button\">\n                    <div class=\"span-icon\">\n                        <div class=\"flaticon-file\"></div>\n                    </div>\n                    <div class=\"span-title\">\n                        Raw Results\n                    </div>\n                    <div class=\"span-mode\"></div>\n                </div>\n                <div id=\"drop_raw_abuseipdb\" class=\"collapse\" aria-labelledby=\"drop_r_abuseipdb\" style=\"\">\n                    <div class=\"card-body\">\n                        <div id='abuseipdb_raw_ace'>{{ results| tojson(indent=4) }}</div>\n                    </div>\n                </div>\n            </div>\n        </div>\n    </div>\n</div> \n<script>\nvar abuseipdb_in_raw = ace.edit(\"abuseipdb_raw_ace\",\n{\n    autoScrollEditorIntoView: true,\n    minLines: 30,\n});\nabuseipdb_in_raw.setReadOnly(true);\nabuseipdb_in_raw.setTheme(\"ace/theme/tomorrow\");\nabuseipdb_in_raw.session.setMode(\"ace/mode/json\");\nabuseipdb_in_raw.renderer.setShowGutter(true);\nabuseipdb_in_raw.setOption(\"showLineNumbers\", true);\nabuseipdb_in_raw.setOption(\"showPrintMargin\", false);\nabuseipdb_in_raw.setOption(\"displayIndentGuides\", true);\nabuseipdb_in_raw.setOption(\"maxLines\", \"Infinity\");\nabuseipdb_in_raw.session.setUseWrapMode(true);\nabuseipdb_in_raw.setOption(\"indentedSoftWrap\", true);\nabuseipdb_in_raw.renderer.setScrollMargin(8, 5);\n</script> ",
        "mandatory": False,
        "type": "textfield_html",
        "section": "Templates"
    }
    
]