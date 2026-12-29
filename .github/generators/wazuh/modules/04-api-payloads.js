'use strict';

/**
 * Moduł 04: Ładunki REST API (JSON) dla ustawień, których w Wazuh 5.0 nie przechowuje się
 * w statycznych plikach demonów:
 *  - Wazuh Manager API (:55000): /security/config, grupy agentów, role i polityki RBAC
 *  - Wazuh Indexer / OpenSearch 3 API (:9200): ustawienia Content Managera, polityki ISM,
 *    repozytorium snapshotów, integracje/detektory Security Analytics, monitory korelacyjne
 *    per-bucket Alerting, monitory Active Response oraz kanały OpenSearch Notifications.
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

  // 3. Role i polityki RBAC w Wazuh Manager API
  const roles = [
    {
      name: 'soc_tier2_analyst_api',
      description: 'Rola analityka SOC — odczyt stanu agentów, grup, MITRE i klastra bez zmian konfiguracji'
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
      description: 'Rola audytora Purple Team do porównania wyników detekcji podczas pentestu (ściśle Read-Only)'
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

  files['api/manager/rbac-roles.json'] = prettyJson({ roles });
  files['api/manager/rbac-policies.json'] = prettyJson({ policies });

  return files;
}

function buildIndexerApiPayloads(a) {
  const files = {};
  const detectorMins = parseMinutesInt(a.security_analytics_detector_interval, 1);
  const ctiMins = parseMinutesInt(a.cti_sync_interval_minutes, 60);

  // 1. Dynamiczne ustawienia klastra Wazuh Indexer (PUT /_cluster/settings)
  const persistentSettings = {
    'plugins.content_manager.catalog.sync_interval': `${ctiMins}m`,
    'plugins.content_manager.catalog.create_detectors': true,
    'plugins.content_manager.security_analytics.detector_interval': `${detectorMins}m`
  };
  if (a.active_response_enabled) {
    persistentSettings['plugins.notifications.max_active_responses'] = Number(a.max_active_responses_limit) || 20;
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
  const triggerSeverity = String(a.notification_min_severity || '2');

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
            actions: []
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
                    sources: [
                      { source_ip: { terms: { field: 'source.ip' } } }
                    ]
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
            severity: triggerSeverity,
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
            actions: []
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
                    sources: [
                      { agent_name: { terms: { field: 'wazuh.agent.name' } } }
                    ]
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
            actions: []
          }
        }
      ]
    });
  }

  // 7. Konfiguracja Active Response Monitor w modelu Wazuh 5.0 (wazuh-active-responses)
  if (a.active_response_enabled) {
    files['api/indexer/monitor-active-response-trigger.json'] = prettyJson({
      active_response_definition: {
        name: 'pentest_block_attacker_ip',
        description: 'Stateful blokada źródłowego IP atakującego z ochroną whitelisty',
        executable: 'custom-block-attacker-ip.py',
        type: 'stateful',
        stateful_timeout: Number(a.active_response_block_ip_timeout_sec) || 600,
        location: 'local',
        extra_arguments: null
      },
      active_response_monitor: {
        name: 'pentest_active_response_monitor',
        monitor_type: 'active_response_monitor',
        index: 'wazuh-findings-v5-*',
        interval_minutes: 1,
        extraction_query: {
          description: 'Wyzwalanie Active Response dla krytycznych ataków webowych oraz brute-force',
          queries: [
            {
              name: 'web_exploit_finding',
              query: 'wazuh.rule.tags:attack.t1190 AND wazuh.rule.level:(high OR critical)',
              tags: ['ar_block_ip']
            },
            {
              name: 'revshell_finding',
              query: 'wazuh.rule.tags:attack.t1059.004 AND wazuh.rule.level:critical',
              tags: ['ar_quarantine']
            }
          ]
        },
        trigger: {
          name: 'ar_immediate_block_trigger',
          severity: '1',
          condition: 'query[tag=ar_block_ip]',
          action_name: 'run_pentest_block_attacker_ip',
          active_response: 'pentest_block_attacker_ip'
        }
      }
    });
  }

  // 8. Kanał OpenSearch Notifications (/_plugins/_notifications/configs)
  if (a.enable_alert_notifications) {
    const chanType = a.notification_channel_type || 'webhook_soar';
    let configPayload;

    if (chanType === 'smtp_email') {
      configPayload = {
        config_id: `soc-alert-channel-${a.deployment_env_name}`,
        config: {
          name: `SOC SMTP Alert Channel (${a.deployment_env_name})`,
          description: 'Kanał powiadomień e-mail TLS dla krytycznych alertów pentestowych',
          config_type: 'email',
          is_enabled: true,
          email: {
            email_account_id: 'soc_smtp_account',
            recipient_list: [{ recipient: 'soc-alerts@lab.internal' }]
          }
        }
      };
    } else if (chanType === 'slack_teams') {
      configPayload = {
        config_id: `soc-alert-channel-${a.deployment_env_name}`,
        config: {
          name: `SOC Chat Webhook (${a.deployment_env_name})`,
          description: 'Kanał Slack / Microsoft Teams dla alertów o ważności 1–2',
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
      };
    } else {
      configPayload = {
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
