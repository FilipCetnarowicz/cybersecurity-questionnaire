'use strict';

/**
 * Moduł 04: Ładunki REST API (JSON) dla ustawień zarządzanych dynamicznie w Wazuh 5.0:
 *  - Wazuh Manager API (:55000): /security/config, grupy agentów, role i polityki RBAC
 *  - Wazuh Indexer / OpenSearch 3 API (:9200): bezinwazyjne role i mapowania OpenSearch Security,
 *    ustawienia Content Managera i limitów zasobów, polityki ISM, repozytorium snapshotów,
 *    integracje/detektory Security Analytics, monitory korelacyjne per-bucket Alerting,
 *    kanały i monitory Active Response (doc_level_monitor) oraz kanały OpenSearch Notifications.
 */

const { computeCapacitySummary } = require('../validators');

function prettyJson(obj) {
  return JSON.stringify(obj, null, 2) + '\n';
}

function parseMinutesInt(strVal, fallback) {
  const n = parseInt(String(strVal || ''), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function buildManagerApiPayloads(a) {
  const files = {};
  const cap = computeCapacitySummary(a);

  // 1. PUT /security/config
  files['api/manager/security-config.json'] = prettyJson({
    auth_token_exp_timeout: Number(a.manager_api_jwt_timeout) || 600,
    rbac_mode: a.manager_api_rbac_mode || 'white'
  });

  // 2. Lista docelowych grup agentów (POST /groups)
  files['api/manager/agent-groups.json'] = prettyJson({
    groups: cap.enabledGroups.map((groupId) => ({
      group_id: groupId,
      description: `Centralna grupa polityk Wazuh 5.0 (${a.deployment_env_name}): ${groupId}`
    }))
  });

  // 3. Role i polityki RBAC w Wazuh Manager API (wraz z mapowaniem run_as dla grup SSO/AD)
  const roles = [
    {
      name: 'soc_tier2_analyst_api',
      description: 'Rola analityka SOC — odczyt stanu agentów, grup, MITRE i klastra bez zmian konfiguracji',
      policy_name: 'soc_tier2_readonly_policy',
      backend_role: a.auth_identity_provider !== 'internal_only' ? (a.sso_analyst_backend_role || 'soc_analyst') : 'soc_analyst'
    }
  ];
  const policies = [
    {
      name: 'soc_tier2_readonly_policy',
      policy: {
        actions: [
          'agent:read',
          'group:read',
          'cluster:read',
          'cluster:status',
          'mitre:read',
          'sca:read',
          'syscheck:read',
          'syscollector:read',
          'vulnerability:read'
        ],
        resources: ['*:*:*'],
        effect: 'allow'
      }
    }
  ];

  if (a.create_pentest_auditor_role) {
    roles.push({
      name: 'pentest_purple_auditor_api',
      description: 'Rola audytora Purple Team do porównania wyników detekcji podczas pentestu (ściśle Read-Only)',
      policy_name: 'pentest_auditor_readonly_policy',
      backend_role: 'pentest_auditor'
    });
    policies.push({
      name: 'pentest_auditor_readonly_policy',
      policy: {
        actions: [
          'agent:read',
          'group:read',
          'mitre:read',
          'sca:read',
          'syscheck:read',
          'vulnerability:read'
        ],
        resources: ['*:*:*'],
        effect: 'allow'
      }
    });
  }

  files['api/manager/rbac-roles.json'] = prettyJson({
    sso_admin_backend_role: a.auth_identity_provider !== 'internal_only' ? (a.sso_admin_backend_role || null) : null,
    roles
  });
  files['api/manager/rbac-policies.json'] = prettyJson({ policies });

  return files;
}

function buildNotificationActions(a, monitorSeverity) {
  if (!a.enable_alert_notifications) return [];
  const minSev = Number(a.notification_min_severity) || 2;
  const sevNum = Number(monitorSeverity) || 2;
  if (sevNum > minSev) return [];

  return [
    {
      name: 'Powiadom kanał alarmowy SOC / SOAR',
      destination_id: `soc-alert-channel-${a.deployment_env_name}`,
      subject_template: {
        source: `[Wazuh 5.0 ${a.deployment_env_name}] {{ctx.monitor.name}}`,
        lang: 'mustache'
      },
      message_template: {
        source:
          'Monitor: {{ctx.monitor.name}}\nWyzwalacz: {{ctx.trigger.name}} (Severity {{ctx.trigger.severity}})\nOkno: {{ctx.periodStart}} -> {{ctx.periodEnd}}\nLiczba wygenerowanych alertów: {{ctx.alerts.size}}',
        lang: 'mustache'
      },
      throttle_enabled: true,
      throttle: {
        value: 10,
        unit: 'MINUTES'
      }
    }
  ];
}

function buildIndexerApiPayloads(a) {
  const files = {};
  const detectorMins = parseMinutesInt(a.security_analytics_detector_interval, 1);
  const ctiMins = parseMinutesInt(a.cti_sync_interval_minutes, 60);

  // 0. Bezinwazyjne role i mapowania ról OpenSearch Security (PUT /_plugins/_security/api/roles/...)
  //    Gwarantuje zachowanie wszystkich wbudowanych kont systemowych (admin, kibanaserver, wazuh-manager).
  const securityRoles = {
    soc_tier2_analyst: {
      cluster_permissions: [
        'cluster_composite_ops_ro',
        'cluster:admin/opendistro/alerting/alerts/get',
        'cluster:admin/opendistro/alerting/alerts/ack'
      ],
      index_permissions: [
        {
          index_patterns: [
            'wazuh-findings-v5-*',
            '.ds-wazuh-findings-v5-*',
            'wazuh-events-v5-*',
            '.ds-wazuh-events-v5-*',
            'wazuh-states-*'
          ],
          allowed_actions: ['read', 'search', 'get']
        }
      ]
    }
  };

  const analystBackendRoles = ['soc_analyst'];
  if (a.auth_identity_provider !== 'internal_only' && a.sso_analyst_backend_role) {
    analystBackendRoles.push(a.sso_analyst_backend_role);
  }

  const securityRolesMapping = {
    custom_mappings: {
      soc_tier2_analyst: {
        backend_roles: [...new Set(analystBackendRoles)],
        hosts: [],
        users: []
      }
    },
    append_all_access_backend_role:
      a.auth_identity_provider !== 'internal_only' && a.sso_admin_backend_role
        ? a.sso_admin_backend_role
        : null
  };

  if (a.create_pentest_auditor_role) {
    securityRoles.pentest_purple_auditor = {
      cluster_permissions: ['cluster_composite_ops_ro'],
      index_permissions: [
        {
          index_patterns: [
            'wazuh-findings-v5-*',
            '.ds-wazuh-findings-v5-*',
            'wazuh-states-vulnerabilities*',
            'wazuh-states-sca*'
          ],
          allowed_actions: ['read', 'search']
        }
      ]
    };
    securityRolesMapping.custom_mappings.pentest_purple_auditor = {
      backend_roles: ['pentest_auditor'],
      hosts: [],
      users: ['pentest_auditor']
    };
  }

  files['api/indexer/security-roles.json'] = prettyJson({ roles: securityRoles });
  files['api/indexer/security-roles-mapping.json'] = prettyJson(securityRolesMapping);

  // 1. Dynamiczne ustawienia klastra Wazuh Indexer 5.0 (PUT /_cluster/settings)
  //    UWAGA: sync_interval w Wazuh 5.0 przyjmuje liczbę całkowitą minut (Integer).
  const persistentSettings = {
    'plugins.content_manager.catalog.sync_interval': ctiMins,
    'plugins.content_manager.telemetry.enabled': !a.dashboard_disable_telemetry_banners,
    'plugins.alerting.monitor.max_monitors': 50,
    'plugins.security_analytics.max_detectors': 25
  };
  if (a.active_response_enabled) {
    persistentSettings['plugins.notifications.max_active_responses'] = Number(a.max_active_responses_limit) || 20;
  }
  if (a.enable_alert_notifications && a.notification_channel_type !== 'smtp_email') {
    // Zezwolenie na wewnętrzne serwery SOAR w sieciach prywatnych RFC1918 przy utrzymaniu blokady loopback/IMDS SSRF
    persistentSettings['opensearch.notifications.core.http.host_deny_list'] = [
      '127.0.0.0/8',
      '169.254.0.0/16',
      '::1/128',
      'fe80::/10'
    ];
  }

  files['api/indexer/cluster-settings.json'] = prettyJson({
    persistent: persistentSettings
  });

  // 2. Polityka ISM dla wazuh-findings-v5-*
  files['api/indexer/ism-findings-retention.json'] = prettyJson({
    policy: {
      description: `Polityka retencji ISM dla wazuh-findings-v5-* (${a.ism_findings_retention_days} dni, rollover ${a.ism_rollover_max_size_gb})`,
      default_state: 'hot',
      states: [
        {
          name: 'hot',
          actions: [
            {
              rollover: {
                min_primary_shard_size: a.ism_rollover_max_size_gb || '10gb',
                min_index_age: '7d'
              }
            }
          ],
          transitions: [
            {
              state_name: 'retain',
              conditions: {
                min_index_age: '7d'
              }
            }
          ]
        },
        {
          name: 'retain',
          actions: [
            {
              read_only: {}
            }
          ],
          transitions: [
            {
              state_name: 'delete',
              conditions: {
                min_index_age: `${Number(a.ism_findings_retention_days) || 90}d`
              }
            }
          ]
        },
        {
          name: 'delete',
          actions: [
            {
              delete: {}
            }
          ],
          transitions: []
        }
      ],
      ism_template: [
        {
          index_patterns: ['wazuh-findings-v5-*', '.ds-wazuh-findings-v5-*'],
          priority: 200
        }
      ]
    }
  });

  // 3. Polityka ISM dla wazuh-events-v5-* (zwiększona retencja na czas pentestu celem threat huntingu)
  files['api/indexer/ism-events-retention.json'] = prettyJson({
    policy: {
      description: `Polityka retencji ISM dla surowych znormalizowanych zdarzeń wazuh-events-v5-* (${a.ism_raw_events_retention_days} dni pod pentest)`,
      default_state: 'hot_events',
      states: [
        {
          name: 'hot_events',
          actions: [
            {
              rollover: {
                min_primary_shard_size: a.ism_rollover_max_size_gb || '10gb',
                min_index_age: '1d'
              }
            }
          ],
          transitions: [
            {
              state_name: 'delete_events',
              conditions: {
                min_index_age: `${Number(a.ism_raw_events_retention_days) || 14}d`
              }
            }
          ]
        },
        {
          name: 'delete_events',
          actions: [
            {
              delete: {}
            }
          ],
          transitions: []
        }
      ],
      ism_template: [
        {
          index_patterns: ['wazuh-events-v5-*', '.ds-wazuh-events-v5-*'],
          priority: 200
        }
      ]
    }
  });

  // 4. Lokalne repozytorium snapshotów dowodowych z pentestu
  if (a.enable_local_index_snapshots) {
    files['api/indexer/snapshot-repository.json'] = prettyJson({
      type: 'fs',
      settings: {
        location: '/var/backups/wazuh-snapshots',
        compress: true,
        max_snapshot_bytes_per_sec: '100mb',
        max_restore_bytes_per_sec: '100mb'
      }
    });
  }

  // 5. Definicja customowej integracji Content Managera i detektora Security Analytics
  if (a.enable_custom_wcs_decoders) {
    files['api/indexer/content-manager-integrations.json'] = prettyJson({
      space: 'draft',
      root_decoder: 'decoder/core-wazuh-message/0',
      integrations: [
        {
          title: 'custom-core',
          category: 'unclassified',
          author: `SecOps (${a.deployment_env_name})`,
          enabled: true
        },
        {
          title: a.custom_integration_name || 'corp-pentest-custom',
          category: 'system-activity',
          author: `SecOps (${a.deployment_env_name})`,
          enabled: true
        }
      ]
    });
  }

  files['api/indexer/detector-pentest-custom.json'] = prettyJson({
    name: `wazuh5-pentest-custom-detector-${a.deployment_env_name}`,
    detector_type: a.enable_custom_wcs_decoders ? (a.custom_integration_name || 'corp-pentest-custom') : 'windows',
    description: 'Detektor Security Analytics uruchamiający customowe reguły Sigma pod pentest',
    enabled: true,
    schedule: {
      period: {
        interval: detectorMins,
        unit: 'MINUTES'
      }
    },
    inputs: [
      {
        detector_input: {
          description: 'Strumienie zdarzeń Wazuh 5.0 objęte detekcją pentestową',
          indices: [
            'wazuh-events-v5-system-activity',
            'wazuh-events-v5-access-management',
            'wazuh-events-v5-applications',
            'wazuh-events-v5-network-activity'
          ],
          custom_rules: []
        }
      }
    ]
  });

  // 6. Monitory korelacyjne OpenSearch Alerting (per-bucket monitors na wazuh-findings-v5-*)
  if (a.enable_correlation_bruteforce_success) {
    const failedThreshold = Number(a.bruteforce_failed_threshold) || 5;
    const windowMins = Number(a.bruteforce_window_minutes) || 10;

    files['api/indexer/monitor-bruteforce-then-success.json'] = prettyJson({
      type: 'monitor',
      monitor_type: 'bucket_level_monitor',
      name: `[Pentest] Udane logowanie po serii >=${failedThreshold} błędnych prób (${windowMins}m)`,
      enabled: true,
      schedule: {
        period: {
          interval: 1,
          unit: 'MINUTES'
        }
      },
      inputs: [
        {
          search: {
            indices: ['wazuh-findings-v5-*'],
            query: {
              size: 0,
              query: {
                bool: {
                  filter: [
                    {
                      range: {
                        '@timestamp': {
                          gte: `{{period_end}}||-${windowMins}m`,
                          lte: '{{period_end}}',
                          format: 'epoch_millis'
                        }
                      }
                    },
                    {
                      terms: {
                        'event.action': ['authentication-failure', 'logged-in', 'logon-failed', 'user_login']
                      }
                    }
                  ]
                }
              },
              aggregations: {
                composite_agg: {
                  composite: {
                    sources: [
                      { source_ip: { terms: { field: 'source.ip' } } },
                      { agent_name: { terms: { field: 'wazuh.agent.name' } } }
                    ]
                  },
                  aggs: {
                    failed: {
                      filter: { terms: { 'event.outcome': ['failure'] } },
                      aggs: { first_failure: { min: { field: '@timestamp' } } }
                    },
                    succeeded: {
                      filter: { terms: { 'event.outcome': ['success'] } },
                      aggs: { last_success: { max: { field: '@timestamp' } } }
                    }
                  }
                }
              }
            }
          }
        }
      ],
      triggers: [
        {
          bucket_level_trigger: {
            name: 'Przełamanie uwierzytelniania metodą Brute-Force',
            severity: '1',
            condition: {
              buckets_path: {
                failed: 'failed._count',
                succeeded: 'succeeded._count',
                first_failure: 'failed>first_failure',
                last_success: 'succeeded>last_success'
              },
              parent_bucket_path: 'composite_agg',
              script: {
                source: `params.failed >= ${failedThreshold} && params.succeeded >= 1 && params.last_success > params.first_failure`,
                lang: 'painless'
              },
              gap_policy: 'skip'
            },
            actions: buildNotificationActions(a, '1')
          }
        }
      ]
    });
  }

  if (a.enable_correlation_password_spraying) {
    const distinctUsers = Number(a.password_spraying_distinct_users) || 6;

    files['api/indexer/monitor-password-spraying.json'] = prettyJson({
      type: 'monitor',
      monitor_type: 'bucket_level_monitor',
      name: `[Pentest] Atak Password Spraying (>=${distinctUsers} różnych kont z jednego IP w 15m)`,
      enabled: true,
      schedule: {
        period: {
          interval: 2,
          unit: 'MINUTES'
        }
      },
      inputs: [
        {
          search: {
            indices: ['wazuh-findings-v5-*'],
            query: {
              size: 0,
              query: {
                bool: {
                  filter: [
                    {
                      range: {
                        '@timestamp': {
                          gte: '{{period_end}}||-15m',
                          lte: '{{period_end}}',
                          format: 'epoch_millis'
                        }
                      }
                    },
                    {
                      term: { 'event.outcome': 'failure' }
                    }
                  ]
                }
              },
              aggregations: {
                by_source_ip: {
                  composite: {
                    sources: [{ source_ip: { terms: { field: 'source.ip' } } }]
                  },
                  aggs: {
                    unique_users: {
                      cardinality: { field: 'user.name' }
                    }
                  }
                }
              }
            }
          }
        }
      ],
      triggers: [
        {
          bucket_level_trigger: {
            name: 'Wykryto rozproszone odgadywanie haseł (Password Spraying)',
            severity: '2',
            condition: {
              buckets_path: {
                unique_users: 'unique_users'
              },
              parent_bucket_path: 'by_source_ip',
              script: {
                source: `params.unique_users >= ${distinctUsers}`,
                lang: 'painless'
              },
              gap_policy: 'skip'
            },
            actions: buildNotificationActions(a, '2')
          }
        }
      ]
    });
  }

  if (a.enable_correlation_fim_ransomware) {
    const fimThreshold = Number(a.fim_mass_change_threshold) || 35;

    files['api/indexer/monitor-fim-mass-modification.json'] = prettyJson({
      type: 'monitor',
      monitor_type: 'bucket_level_monitor',
      name: `[Pentest] Lawinowa zmiana/usuwanie plików FIM (>=${fimThreshold} plików w 2m — Ransomware/Wiper)`,
      enabled: true,
      schedule: {
        period: {
          interval: 1,
          unit: 'MINUTES'
        }
      },
      inputs: [
        {
          search: {
            indices: ['wazuh-findings-v5-*'],
            query: {
              size: 0,
              query: {
                bool: {
                  filter: [
                    {
                      range: {
                        '@timestamp': {
                          gte: '{{period_end}}||-2m',
                          lte: '{{period_end}}',
                          format: 'epoch_millis'
                        }
                      }
                    },
                    {
                      terms: { 'event.category': ['file'] }
                    }
                  ]
                }
              },
              aggregations: {
                by_agent: {
                  composite: {
                    sources: [{ agent_name: { terms: { field: 'wazuh.agent.name' } } }]
                  },
                  aggs: {
                    fim_changes: {
                      value_count: { field: 'file.path' }
                    }
                  }
                }
              }
            }
          }
        }
      ],
      triggers: [
        {
          bucket_level_trigger: {
            name: 'Anomalia masowej modyfikacji plików FIM',
            severity: '1',
            condition: {
              buckets_path: {
                fim_changes: 'fim_changes'
              },
              parent_bucket_path: 'by_agent',
              script: {
                source: `params.fim_changes >= ${fimThreshold}`,
                lang: 'painless'
              },
              gap_policy: 'skip'
            },
            actions: buildNotificationActions(a, '1')
          }
        }
      ]
    });
  }

  // 7. Kanały Active Response (POST /_plugins/_notifications/configs z config_type: "active_response")
  //    oraz monitor wyzwalający doc_level_monitor z wymaganym szablonem {{ctx.alerts.0.related_doc_ids}}
  if (a.active_response_enabled) {
    const arTimeout = Number(a.active_response_block_ip_timeout_sec) || 600;
    const blockChannelId = `ar-block-ip-${a.deployment_env_name}`;
    const quarantineChannelId = `ar-quarantine-host-${a.deployment_env_name}`;

    const arChannels = [
      {
        config_id: blockChannelId,
        config: {
          name: 'pentest_block_attacker_ip',
          description: 'Stateful blokada źródłowego IP atakującego z ochroną whitelisty',
          config_type: 'active_response',
          is_enabled: true,
          active_response: {
            executable: 'custom-block-attacker-ip.py',
            extra_arguments: null,
            location: 'local',
            agent_id: null,
            type: 'stateful',
            stateful_timeout: arTimeout
          }
        }
      }
    ];

    const docQueries = [
      {
        id: 'ar_web_or_bruteforce_ip',
        name: 'web_exploit_or_bruteforce',
        query: 'wazuh.rule.tags:(attack.t1190 OR attack.t1110) AND wazuh.rule.level:(high OR critical)',
        tags: ['ar_block_ip']
      }
    ];

    const docTriggers = [
      {
        document_level_trigger: {
          id: 'trigger_ar_block_ip',
          name: 'Blokada źródłowego IP atakującego (stateful)',
          severity: '1',
          condition: {
            script: {
              source: 'query[tag=ar_block_ip]',
              lang: 'painless'
            }
          },
          actions: [
            {
              id: 'action_ar_block_ip',
              name: 'Uruchom custom-block-attacker-ip.py',
              destination_id: blockChannelId,
              subject_template: {
                source: 'Wazuh 5.0 Active Response Block IP',
                lang: 'mustache'
              },
              message_template: {
                source: '{{ctx.alerts.0.related_doc_ids}}',
                lang: 'mustache'
              },
              throttle_enabled: false
            }
          ]
        }
      }
    ];

    if (a.active_response_host_quarantine) {
      arChannels.push({
        config_id: quarantineChannelId,
        config: {
          name: 'pentest_quarantine_host',
          description: 'Stateful kwarantanna sieciowa skompromitowanego hosta Linux z zachowaniem kanału 1517',
          config_type: 'active_response',
          is_enabled: true,
          active_response: {
            executable: 'custom-quarantine-host.py',
            extra_arguments: null,
            location: 'local',
            agent_id: null,
            type: 'stateful',
            stateful_timeout: arTimeout
          }
        }
      });

      docQueries.push({
        id: 'ar_revshell_quarantine',
        name: 'revshell_critical_finding',
        query: 'wazuh.rule.tags:attack.t1059.004 AND wazuh.rule.level:critical',
        tags: ['ar_quarantine']
      });

      docTriggers.push({
        document_level_trigger: {
          id: 'trigger_ar_quarantine',
          name: 'Izolacja sieciowa skompromitowanego hosta (Reverse Shell)',
          severity: '1',
          condition: {
            script: {
              source: 'query[tag=ar_quarantine]',
              lang: 'painless'
            }
          },
          actions: [
            {
              id: 'action_ar_quarantine',
              name: 'Uruchom custom-quarantine-host.py',
              destination_id: quarantineChannelId,
              subject_template: {
                source: 'Wazuh 5.0 Active Response Host Quarantine',
                lang: 'mustache'
              },
              message_template: {
                source: '{{ctx.alerts.0.related_doc_ids}}',
                lang: 'mustache'
              },
              throttle_enabled: false
            }
          ]
        }
      });
    }

    files['api/indexer/active-response-channels.json'] = prettyJson({ channels: arChannels });
    files['api/indexer/monitor-active-response-trigger.json'] = prettyJson({
      type: 'monitor',
      monitor_type: 'doc_level_monitor',
      name: `[Pentest] Active Response Monitor (${a.deployment_env_name})`,
      enabled: true,
      schedule: {
        period: {
          interval: 1,
          unit: 'MINUTES'
        }
      },
      inputs: [
        {
          doc_level_input: {
            description: 'Ewaluacja nowych rekordów wazuh-findings-v5-* pod kątem automatycznej reakcji Active Response',
            indices: ['wazuh-findings-v5-*'],
            queries: docQueries
          }
        }
      ],
      triggers: docTriggers
    });
  }

  // 8. Kanał OpenSearch Notifications (POST /_plugins/_notifications/configs)
  if (a.enable_alert_notifications) {
    const chanType = a.notification_channel_type || 'webhook_soar';
    let configPayload;

    if (chanType === 'smtp_email') {
      const smtpHostRaw = String(a.notification_target_endpoint || 'smtp.lab.internal').replace(/^https?:\/\//, '').split('/')[0];
      const [smtpHost, smtpPortStr] = smtpHostRaw.split(':');
      configPayload = {
        sender_account: {
          config_id: `soc-smtp-sender-${a.deployment_env_name}`,
          config: {
            name: `SOC SMTP TLS Sender (${a.deployment_env_name})`,
            description: 'Konto nadawcze SMTP z szyfrowaniem STARTTLS (poświadczenia w opensearch-keystore wg SECRETS.md)',
            config_type: 'smtp_account',
            is_enabled: true,
            smtp_account: {
              host: smtpHost || 'smtp.lab.internal',
              port: Number(smtpPortStr) || 587,
              method: 'start_tls',
              from_address: `wazuh-alerts@${a.host_fqdn}`
            }
          }
        },
        channel: {
          config_id: `soc-alert-channel-${a.deployment_env_name}`,
          config: {
            name: `SOC SMTP Alert Channel (${a.deployment_env_name})`,
            description: 'Kanał powiadomień e-mail TLS dla krytycznych alertów pentestowych',
            config_type: 'email',
            is_enabled: true,
            email: {
              email_account_id: `soc-smtp-sender-${a.deployment_env_name}`,
              recipient_list: [{ recipient: `soc-alerts@${a.host_fqdn}` }]
            }
          }
        }
      };
    } else if (chanType === 'slack_teams') {
      configPayload = {
        channel: {
          config_id: `soc-alert-channel-${a.deployment_env_name}`,
          config: {
            name: `SOC Chat Webhook (${a.deployment_env_name})`,
            description: 'Kanał Slack / Microsoft Teams dla alertów incydentowych',
            config_type: 'webhook',
            is_enabled: true,
            webhook: {
              url: `${a.notification_target_endpoint}`,
              header_params: {
                'Content-Type': 'application/json',
                Authorization: 'Bearer __WEBHOOK_SECRET_INJECTED_AT_DEPLOY_TIME__'
              },
              method: 'POST'
            }
          }
        }
      };
    } else {
      configPayload = {
        channel: {
          config_id: `soc-alert-channel-${a.deployment_env_name}`,
          config: {
            name: `SOAR / Incident Response Webhook (${a.deployment_env_name})`,
            description: 'Integracja HTTPS z platformą SOAR (Shuffle / TheHive / Jira)',
            config_type: 'webhook',
            is_enabled: true,
            webhook: {
              url: `${a.notification_target_endpoint}`,
              header_params: {
                'Content-Type': 'application/json',
                'X-SOAR-Token': '__WEBHOOK_SECRET_INJECTED_AT_DEPLOY_TIME__'
              },
              method: 'POST'
            }
          }
        }
      };
    }

    files['api/indexer/notification-channels.json'] = prettyJson(configPayload);
  }

  return files;
}

function buildApiPayloadFiles(answers) {
  return {
    ...buildManagerApiPayloads(answers),
    ...buildIndexerApiPayloads(answers)
  };
}

module.exports = { buildApiPayloadFiles };
