# AgentConfig

- [1. Property `AgentConfig > agent`](#agent)
  - [1.1. Property `AgentConfig > agent > fields`](#agent_fields)
  - [1.2. Property `AgentConfig > agent > id`](#agent_id)
  - [1.3. Property `AgentConfig > agent > tags`](#agent_tags)
    - [1.3.1. AgentConfig > agent > tags > tags items](#agent_tags_items)
- [2. Property `AgentConfig > discover`](#discover)
  - [2.1. Property `AgentConfig > discover > exclude`](#discover_exclude)
    - [2.1.1. AgentConfig > discover > exclude > exclude items](#discover_exclude_items)
  - [2.2. Property `AgentConfig > discover > overrides`](#discover_overrides)
    - [2.2.1. Property `AgentConfig > discover > overrides > ServiceOverride`](#discover_overrides_additionalProperties)
      - [2.2.1.1. Property `AgentConfig > discover > overrides > additionalProperties > config`](#discover_overrides_additionalProperties_config)
      - [2.2.1.2. Property `AgentConfig > discover > overrides > additionalProperties > paths`](#discover_overrides_additionalProperties_paths)
        - [2.2.1.2.1. AgentConfig > discover > overrides > additionalProperties > paths > paths items](#discover_overrides_additionalProperties_paths_items)
  - [2.3. Property `AgentConfig > discover > rescan_secs`](#discover_rescan_secs)
  - [2.4. Property `AgentConfig > discover > services`](#discover_services)
    - [2.4.1. Property `AgentConfig > discover > services > anyOf > SelectionKeyword`](#discover_services_anyOf_i0)
      - [2.4.1.1. Property `AgentConfig > discover > services > anyOf > item 0 > oneOf > item 0`](#discover_services_anyOf_i0_oneOf_i0)
      - [2.4.1.2. Property `AgentConfig > discover > services > anyOf > item 0 > oneOf > item 1`](#discover_services_anyOf_i0_oneOf_i1)
    - [2.4.2. Property `AgentConfig > discover > services > anyOf > item 1`](#discover_services_anyOf_i1)
      - [2.4.2.1. AgentConfig > discover > services > anyOf > item 1 > item 1 items](#discover_services_anyOf_i1_items)
- [3. Property `AgentConfig > pipeline`](#pipeline)
  - [3.1. Property `AgentConfig > pipeline > attempt_timeout_ms`](#pipeline_attempt_timeout_ms)
  - [3.2. Property `AgentConfig > pipeline > backoff_max_secs`](#pipeline_backoff_max_secs)
  - [3.3. Property `AgentConfig > pipeline > heartbeat_secs`](#pipeline_heartbeat_secs)
  - [3.4. Property `AgentConfig > pipeline > max_bytes`](#pipeline_max_bytes)
  - [3.5. Property `AgentConfig > pipeline > max_events`](#pipeline_max_events)
  - [3.6. Property `AgentConfig > pipeline > max_wait_ms`](#pipeline_max_wait_ms)
- [4. Property `AgentConfig > sink`](#sink)
  - [4.1. Property `AgentConfig > sink > oneOf > item 0`](#sink_oneOf_i0)
    - [4.1.1. Property `AgentConfig > sink > oneOf > item 0 > body`](#sink_oneOf_i0_body)
      - [4.1.1.1. Property `AgentConfig > sink > oneOf > item 0 > body > oneOf > item 0`](#sink_oneOf_i0_body_oneOf_i0)
      - [4.1.1.2. Property `AgentConfig > sink > oneOf > item 0 > body > oneOf > item 1`](#sink_oneOf_i0_body_oneOf_i1)
      - [4.1.1.3. Property `AgentConfig > sink > oneOf > item 0 > body > oneOf > item 2`](#sink_oneOf_i0_body_oneOf_i2)
    - [4.1.2. Property `AgentConfig > sink > oneOf > item 0 > delivered_status`](#sink_oneOf_i0_delivered_status)
      - [4.1.2.1. AgentConfig > sink > oneOf > item 0 > delivered_status > delivered_status items](#sink_oneOf_i0_delivered_status_items)
    - [4.1.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints`](#sink_oneOf_i0_endpoints)
      - [4.1.3.1. AgentConfig > sink > oneOf > item 0 > endpoints > EndpointSection](#sink_oneOf_i0_endpoints_items)
        - [4.1.3.1.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth`](#sink_oneOf_i0_endpoints_items_auth)
          - [4.1.3.1.1.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 0`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i0)
            - [4.1.3.1.1.1.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 0 > type`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i0_type)
          - [4.1.3.1.1.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1)
            - [4.1.3.1.1.2.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > password`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_password)
            - [4.1.3.1.1.2.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > password_file`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_password_file)
            - [4.1.3.1.1.2.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > type`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_type)
            - [4.1.3.1.1.2.4. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > user`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_user)
          - [4.1.3.1.1.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2)
            - [4.1.3.1.1.3.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2 > token`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2_token)
            - [4.1.3.1.1.3.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2 > token_file`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2_token_file)
            - [4.1.3.1.1.3.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2 > type`](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2_type)
        - [4.1.3.1.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > url`](#sink_oneOf_i0_endpoints_items_url)
    - [4.1.4. Property `AgentConfig > sink > oneOf > item 0 > gzip`](#sink_oneOf_i0_gzip)
    - [4.1.5. Property `AgentConfig > sink > oneOf > item 0 > headers`](#sink_oneOf_i0_headers)
      - [4.1.5.1. Property `AgentConfig > sink > oneOf > item 0 > headers > additionalProperties`](#sink_oneOf_i0_headers_additionalProperties)
    - [4.1.6. Property `AgentConfig > sink > oneOf > item 0 > proxy`](#sink_oneOf_i0_proxy)
    - [4.1.7. Property `AgentConfig > sink > oneOf > item 0 > tls`](#sink_oneOf_i0_tls)
      - [4.1.7.1. Property `AgentConfig > sink > oneOf > item 0 > tls > client_identity`](#sink_oneOf_i0_tls_client_identity)
      - [4.1.7.2. Property `AgentConfig > sink > oneOf > item 0 > tls > exclusive`](#sink_oneOf_i0_tls_exclusive)
      - [4.1.7.3. Property `AgentConfig > sink > oneOf > item 0 > tls > extra_ca`](#sink_oneOf_i0_tls_extra_ca)
        - [4.1.7.3.1. AgentConfig > sink > oneOf > item 0 > tls > extra_ca > extra_ca items](#sink_oneOf_i0_tls_extra_ca_items)
    - [4.1.8. Property `AgentConfig > sink > oneOf > item 0 > type`](#sink_oneOf_i0_type)
  - [4.2. Property `AgentConfig > sink > oneOf > item 1`](#sink_oneOf_i1)
    - [4.2.1. Property `AgentConfig > sink > oneOf > item 1 > address`](#sink_oneOf_i1_address)
    - [4.2.2. Property `AgentConfig > sink > oneOf > item 1 > facility`](#sink_oneOf_i1_facility)
    - [4.2.3. Property `AgentConfig > sink > oneOf > item 1 > max_message_bytes`](#sink_oneOf_i1_max_message_bytes)
    - [4.2.4. Property `AgentConfig > sink > oneOf > item 1 > tls`](#sink_oneOf_i1_tls)
    - [4.2.5. Property `AgentConfig > sink > oneOf > item 1 > transport`](#sink_oneOf_i1_transport)
      - [4.2.5.1. Property `AgentConfig > sink > oneOf > item 1 > transport > oneOf > item 0`](#sink_oneOf_i1_transport_oneOf_i0)
      - [4.2.5.2. Property `AgentConfig > sink > oneOf > item 1 > transport > oneOf > item 1`](#sink_oneOf_i1_transport_oneOf_i1)
    - [4.2.6. Property `AgentConfig > sink > oneOf > item 1 > type`](#sink_oneOf_i1_type)
  - [4.3. Property `AgentConfig > sink > oneOf > item 2`](#sink_oneOf_i2)
    - [4.3.1. Property `AgentConfig > sink > oneOf > item 2 > connect_timeout_ms`](#sink_oneOf_i2_connect_timeout_ms)
    - [4.3.2. Property `AgentConfig > sink > oneOf > item 2 > type`](#sink_oneOf_i2_type)
    - [4.3.3. Property `AgentConfig > sink > oneOf > item 2 > url`](#sink_oneOf_i2_url)
  - [4.4. Property `AgentConfig > sink > oneOf > item 3`](#sink_oneOf_i3)
    - [4.4.1. Property `AgentConfig > sink > oneOf > item 3 > keep`](#sink_oneOf_i3_keep)
    - [4.4.2. Property `AgentConfig > sink > oneOf > item 3 > max_bytes`](#sink_oneOf_i3_max_bytes)
    - [4.4.3. Property `AgentConfig > sink > oneOf > item 3 > path`](#sink_oneOf_i3_path)
    - [4.4.4. Property `AgentConfig > sink > oneOf > item 3 > type`](#sink_oneOf_i3_type)
- [5. Property `AgentConfig > sources`](#sources)
  - [5.1. AgentConfig > sources > SourceSection](#sources_items)
    - [5.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0`](#sources_items_oneOf_i0)
      - [5.1.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > clean_removed_secs`](#sources_items_oneOf_i0_clean_removed_secs)
      - [5.1.1.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding`](#sources_items_oneOf_i0_encoding)
        - [5.1.1.2.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 0`](#sources_items_oneOf_i0_encoding_oneOf_i0)
        - [5.1.1.2.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 1`](#sources_items_oneOf_i0_encoding_oneOf_i1)
        - [5.1.1.2.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 2`](#sources_items_oneOf_i0_encoding_oneOf_i2)
        - [5.1.1.2.4. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 3`](#sources_items_oneOf_i0_encoding_oneOf_i3)
      - [5.1.1.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > exclude`](#sources_items_oneOf_i0_exclude)
        - [5.1.1.3.1. AgentConfig > sources > sources items > oneOf > item 0 > exclude > exclude items](#sources_items_oneOf_i0_exclude_items)
      - [5.1.1.4. Property `AgentConfig > sources > sources items > oneOf > item 0 > follow_symlinks`](#sources_items_oneOf_i0_follow_symlinks)
      - [5.1.1.5. Property `AgentConfig > sources > sources items > oneOf > item 0 > format`](#sources_items_oneOf_i0_format)
        - [5.1.1.5.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 0`](#sources_items_oneOf_i0_format_oneOf_i0)
        - [5.1.1.5.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 1`](#sources_items_oneOf_i0_format_oneOf_i1)
        - [5.1.1.5.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2`](#sources_items_oneOf_i0_format_oneOf_i2)
          - [5.1.1.5.3.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv`](#sources_items_oneOf_i0_format_oneOf_i2_csv)
            - [5.1.1.5.3.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv > columns`](#sources_items_oneOf_i0_format_oneOf_i2_csv_columns)
              - [5.1.1.5.3.1.1.1. AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv > columns > columns items](#sources_items_oneOf_i0_format_oneOf_i2_csv_columns_items)
            - [5.1.1.5.3.1.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv > header`](#sources_items_oneOf_i0_format_oneOf_i2_csv_header)
      - [5.1.1.6. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity`](#sources_items_oneOf_i0_identity)
        - [5.1.1.6.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity > oneOf > item 0`](#sources_items_oneOf_i0_identity_oneOf_i0)
        - [5.1.1.6.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity > oneOf > item 1`](#sources_items_oneOf_i0_identity_oneOf_i1)
        - [5.1.1.6.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity > oneOf > item 2`](#sources_items_oneOf_i0_identity_oneOf_i2)
      - [5.1.1.7. Property `AgentConfig > sources > sources items > oneOf > item 0 > ignore_older_secs`](#sources_items_oneOf_i0_ignore_older_secs)
      - [5.1.1.8. Property `AgentConfig > sources > sources items > oneOf > item 0 > include`](#sources_items_oneOf_i0_include)
        - [5.1.1.8.1. AgentConfig > sources > sources items > oneOf > item 0 > include > include items](#sources_items_oneOf_i0_include_items)
      - [5.1.1.9. Property `AgentConfig > sources > sources items > oneOf > item 0 > max_line_bytes`](#sources_items_oneOf_i0_max_line_bytes)
      - [5.1.1.10. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline`](#sources_items_oneOf_i0_multiline)
        - [5.1.1.10.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > MultilineSection`](#sources_items_oneOf_i0_multiline_anyOf_i0)
          - [5.1.1.10.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 0 > max_lines`](#sources_items_oneOf_i0_multiline_anyOf_i0_max_lines)
          - [5.1.1.10.1.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 0 > max_wait_ms`](#sources_items_oneOf_i0_multiline_anyOf_i0_max_wait_ms)
          - [5.1.1.10.1.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 0 > start`](#sources_items_oneOf_i0_multiline_anyOf_i0_start)
        - [5.1.1.10.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 1`](#sources_items_oneOf_i0_multiline_anyOf_i1)
      - [5.1.1.11. Property `AgentConfig > sources > sources items > oneOf > item 0 > name`](#sources_items_oneOf_i0_name)
      - [5.1.1.12. Property `AgentConfig > sources > sources items > oneOf > item 0 > paths`](#sources_items_oneOf_i0_paths)
        - [5.1.1.12.1. AgentConfig > sources > sources items > oneOf > item 0 > paths > paths items](#sources_items_oneOf_i0_paths_items)
      - [5.1.1.13. Property `AgentConfig > sources > sources items > oneOf > item 0 > poll_ms`](#sources_items_oneOf_i0_poll_ms)
      - [5.1.1.14. Property `AgentConfig > sources > sources items > oneOf > item 0 > scan_ms`](#sources_items_oneOf_i0_scan_ms)
      - [5.1.1.15. Property `AgentConfig > sources > sources items > oneOf > item 0 > start`](#sources_items_oneOf_i0_start)
        - [5.1.1.15.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > start > oneOf > item 0`](#sources_items_oneOf_i0_start_oneOf_i0)
        - [5.1.1.15.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > start > oneOf > item 1`](#sources_items_oneOf_i0_start_oneOf_i1)
      - [5.1.1.16. Property `AgentConfig > sources > sources items > oneOf > item 0 > type`](#sources_items_oneOf_i0_type)
    - [5.1.2. Property `AgentConfig > sources > sources items > oneOf > item 1`](#sources_items_oneOf_i1)
      - [5.1.2.1. Property `AgentConfig > sources > sources items > oneOf > item 1 > channel`](#sources_items_oneOf_i1_channel)
      - [5.1.2.2. Property `AgentConfig > sources > sources items > oneOf > item 1 > name`](#sources_items_oneOf_i1_name)
      - [5.1.2.3. Property `AgentConfig > sources > sources items > oneOf > item 1 > optional_channels`](#sources_items_oneOf_i1_optional_channels)
        - [5.1.2.3.1. AgentConfig > sources > sources items > oneOf > item 1 > optional_channels > optional_channels items](#sources_items_oneOf_i1_optional_channels_items)
      - [5.1.2.4. Property `AgentConfig > sources > sources items > oneOf > item 1 > query`](#sources_items_oneOf_i1_query)
      - [5.1.2.5. Property `AgentConfig > sources > sources items > oneOf > item 1 > query_list`](#sources_items_oneOf_i1_query_list)
      - [5.1.2.6. Property `AgentConfig > sources > sources items > oneOf > item 1 > start`](#sources_items_oneOf_i1_start)
      - [5.1.2.7. Property `AgentConfig > sources > sources items > oneOf > item 1 > type`](#sources_items_oneOf_i1_type)
    - [5.1.3. Property `AgentConfig > sources > sources items > oneOf > item 2`](#sources_items_oneOf_i2)
      - [5.1.3.1. Property `AgentConfig > sources > sources items > oneOf > item 2 > matches`](#sources_items_oneOf_i2_matches)
        - [5.1.3.1.1. AgentConfig > sources > sources items > oneOf > item 2 > matches > matches items](#sources_items_oneOf_i2_matches_items)
      - [5.1.3.2. Property `AgentConfig > sources > sources items > oneOf > item 2 > name`](#sources_items_oneOf_i2_name)
      - [5.1.3.3. Property `AgentConfig > sources > sources items > oneOf > item 2 > start`](#sources_items_oneOf_i2_start)
      - [5.1.3.4. Property `AgentConfig > sources > sources items > oneOf > item 2 > type`](#sources_items_oneOf_i2_type)
      - [5.1.3.5. Property `AgentConfig > sources > sources items > oneOf > item 2 > units`](#sources_items_oneOf_i2_units)
        - [5.1.3.5.1. AgentConfig > sources > sources items > oneOf > item 2 > units > units items](#sources_items_oneOf_i2_units_items)
- [6. Property `AgentConfig > state_dir`](#state_dir)

**Title:** AgentConfig

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** The whole config file.

| Property                   | Pattern | Type           | Deprecated | Definition                 | Title/Description                                                                                    |
| -------------------------- | ------- | -------------- | ---------- | -------------------------- | ---------------------------------------------------------------------------------------------------- |
| - [agent](#agent )         | No      | object         | No         | In #/$defs/AgentSection    | How the agent names itself in records.                                                               |
| - [discover](#discover )   | No      | object         | No         | In #/$defs/DiscoverSection | Catalogue services to find and read, beside \`sources\`. Off unless named.                           |
| - [pipeline](#pipeline )   | No      | object         | No         | In #/$defs/PipelineSection | Batching and retry tuning.                                                                           |
| + [sink](#sink )           | No      | object         | No         | In #/$defs/SinkSection     | Where to send it.                                                                                    |
| - [sources](#sources )     | No      | array or null  | No         | -                          | What to read. Left out, the platform detects what this host has.                                     |
| - [state_dir](#state_dir ) | No      | string or null | No         | -                          | Cursors and the reject file live here, an absolute path. Defaults to the platform's state directory. |

## <a name="agent"></a>1. Property `AgentConfig > agent`

|                           |                      |
| ------------------------- | -------------------- |
| **Type**                  | `object`             |
| **Required**              | No                   |
| **Additional properties** | Not allowed          |
| **Defined in**            | #/$defs/AgentSection |

**Description:** How the agent names itself in records.

| Property                   | Pattern | Type            | Deprecated | Definition | Title/Description                                                          |
| -------------------------- | ------- | --------------- | ---------- | ---------- | -------------------------------------------------------------------------- |
| - [fields](#agent_fields ) | No      | object          | No         | -          | Stamped on every record under \`fields\`.                                  |
| - [id](#agent_id )         | No      | string or null  | No         | -          | Stamped on every record. Defaults to the host's machine id, else its name. |
| - [tags](#agent_tags )     | No      | array of string | No         | -          | Stamped on every record as \`tags\`, such as a site or a role.             |

### <a name="agent_fields"></a>1.1. Property `AgentConfig > agent > fields`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `object`         |
| **Required**              | No               |
| **Additional properties** | Any type allowed |
| **Default**               | `{}`             |

**Description:** Stamped on every record under `fields`.

| Property                                  | Pattern | Type   | Deprecated | Definition | Title/Description |
| ----------------------------------------- | ------- | ------ | ---------- | ---------- | ----------------- |
| - [](#agent_fields_additionalProperties ) | No      | object | No         | -          | -                 |

### <a name="agent_id"></a>1.2. Property `AgentConfig > agent > id`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |

**Description:** Stamped on every record. Defaults to the host's machine id, else its name.

### <a name="agent_tags"></a>1.3. Property `AgentConfig > agent > tags`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Stamped on every record as `tags`, such as a site or a role.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be | Description |
| ------------------------------- | ----------- |
| [tags items](#agent_tags_items) | -           |

#### <a name="agent_tags_items"></a>1.3.1. AgentConfig > agent > tags > tags items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

## <a name="discover"></a>2. Property `AgentConfig > discover`

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `object`                |
| **Required**              | No                      |
| **Additional properties** | Not allowed             |
| **Defined in**            | #/$defs/DiscoverSection |

**Description:** Catalogue services to find and read, beside `sources`. Off unless named.

| Property                                | Pattern | Type            | Deprecated | Definition                  | Title/Description                                                          |
| --------------------------------------- | ------- | --------------- | ---------- | --------------------------- | -------------------------------------------------------------------------- |
| - [exclude](#discover_exclude )         | No      | array of string | No         | -                           | With \`all\`: the ids to leave out.                                        |
| - [overrides](#discover_overrides )     | No      | object          | No         | -                           | Per service: a config file or log paths that replace what discovery reads. |
| - [rescan_secs](#discover_rescan_secs ) | No      | integer         | No         | -                           | Seconds between looks for services installed since the last.               |
| - [services](#discover_services )       | No      | object          | No         | In #/$defs/ServiceSelection | \`none\`, \`all\`, or a list of catalogue ids.                             |

### <a name="discover_exclude"></a>2.1. Property `AgentConfig > discover > exclude`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** With `all`: the ids to leave out.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be          | Description |
| ---------------------------------------- | ----------- |
| [exclude items](#discover_exclude_items) | -           |

#### <a name="discover_exclude_items"></a>2.1.1. AgentConfig > discover > exclude > exclude items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="discover_overrides"></a>2.2. Property `AgentConfig > discover > overrides`

|                           |                                                                                                 |
| ------------------------- | ----------------------------------------------------------------------------------------------- |
| **Type**                  | `object`                                                                                        |
| **Required**              | No                                                                                              |
| **Additional properties** | [Each additional property must conform to the schema](#discover_overrides_additionalProperties) |

**Description:** Per service: a config file or log paths that replace what discovery reads.

| Property                                        | Pattern | Type   | Deprecated | Definition                 | Title/Description                                                   |
| ----------------------------------------------- | ------- | ------ | ---------- | -------------------------- | ------------------------------------------------------------------- |
| - [](#discover_overrides_additionalProperties ) | No      | object | No         | In #/$defs/ServiceOverride | Fixed places for one service, used instead of what discovery reads. |

#### <a name="discover_overrides_additionalProperties"></a>2.2.1. Property `AgentConfig > discover > overrides > ServiceOverride`

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `object`                |
| **Required**              | No                      |
| **Additional properties** | Not allowed             |
| **Defined in**            | #/$defs/ServiceOverride |

**Description:** Fixed places for one service, used instead of what discovery reads.

| Property                                                     | Pattern | Type            | Deprecated | Definition | Title/Description                                                                        |
| ------------------------------------------------------------ | ------- | --------------- | ---------- | ---------- | ---------------------------------------------------------------------------------------- |
| - [config](#discover_overrides_additionalProperties_config ) | No      | string or null  | No         | -          | The service's config file, in place of the one its registration names. An absolute path. |
| - [paths](#discover_overrides_additionalProperties_paths )   | No      | array of string | No         | -          | Log globs, in place of the ones its config names.                                        |

##### <a name="discover_overrides_additionalProperties_config"></a>2.2.1.1. Property `AgentConfig > discover > overrides > additionalProperties > config`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |
| **Default**  | `null`           |

**Description:** The service's config file, in place of the one its registration names. An absolute path.

##### <a name="discover_overrides_additionalProperties_paths"></a>2.2.1.2. Property `AgentConfig > discover > overrides > additionalProperties > paths`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Log globs, in place of the ones its config names.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                     | Description |
| ------------------------------------------------------------------- | ----------- |
| [paths items](#discover_overrides_additionalProperties_paths_items) | -           |

###### <a name="discover_overrides_additionalProperties_paths_items"></a>2.2.1.2.1. AgentConfig > discover > overrides > additionalProperties > paths > paths items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

### <a name="discover_rescan_secs"></a>2.3. Property `AgentConfig > discover > rescan_secs`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `300`     |

**Description:** Seconds between looks for services installed since the last.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

### <a name="discover_services"></a>2.4. Property `AgentConfig > discover > services`

|                           |                          |
| ------------------------- | ------------------------ |
| **Type**                  | `combining`              |
| **Required**              | No                       |
| **Additional properties** | Any type allowed         |
| **Defined in**            | #/$defs/ServiceSelection |

**Description:** `none`, `all`, or a list of catalogue ids.

| Any of(Option)                                  |
| ----------------------------------------------- |
| [SelectionKeyword](#discover_services_anyOf_i0) |
| [item 1](#discover_services_anyOf_i1)           |

#### <a name="discover_services_anyOf_i0"></a>2.4.1. Property `AgentConfig > discover > services > anyOf > SelectionKeyword`

|                           |                          |
| ------------------------- | ------------------------ |
| **Type**                  | `combining`              |
| **Required**              | No                       |
| **Additional properties** | Any type allowed         |
| **Defined in**            | #/$defs/SelectionKeyword |

**Description:** `none` or `all`.

| One of(Option)                                 |
| ---------------------------------------------- |
| [item 0](#discover_services_anyOf_i0_oneOf_i0) |
| [item 1](#discover_services_anyOf_i0_oneOf_i1) |

##### <a name="discover_services_anyOf_i0_oneOf_i0"></a>2.4.1.1. Property `AgentConfig > discover > services > anyOf > item 0 > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** No services.

Specific value: `"none"`

##### <a name="discover_services_anyOf_i0_oneOf_i1"></a>2.4.1.2. Property `AgentConfig > discover > services > anyOf > item 0 > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** Every catalogue service on this host.

Specific value: `"all"`

#### <a name="discover_services_anyOf_i1"></a>2.4.2. Property `AgentConfig > discover > services > anyOf > item 1`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |

**Description:** These ids, where found.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                   | Description |
| ------------------------------------------------- | ----------- |
| [item 1 items](#discover_services_anyOf_i1_items) | -           |

##### <a name="discover_services_anyOf_i1_items"></a>2.4.2.1. AgentConfig > discover > services > anyOf > item 1 > item 1 items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

## <a name="pipeline"></a>3. Property `AgentConfig > pipeline`

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `object`                |
| **Required**              | No                      |
| **Additional properties** | Not allowed             |
| **Defined in**            | #/$defs/PipelineSection |

**Description:** Batching and retry tuning.

| Property                                              | Pattern | Type    | Deprecated | Definition | Title/Description                                       |
| ----------------------------------------------------- | ------- | ------- | ---------- | ---------- | ------------------------------------------------------- |
| - [attempt_timeout_ms](#pipeline_attempt_timeout_ms ) | No      | integer | No         | -          | Milliseconds one delivery attempt may take. At least 1. |
| - [backoff_max_secs](#pipeline_backoff_max_secs )     | No      | integer | No         | -          | Longest wait between attempts, in seconds. At least 1.  |
| - [heartbeat_secs](#pipeline_heartbeat_secs )         | No      | integer | No         | -          | Seconds between heartbeat records. 0 turns them off.    |
| - [max_bytes](#pipeline_max_bytes )                   | No      | integer | No         | -          | Bytes per batch, at most (estimated). At least 1.       |
| - [max_events](#pipeline_max_events )                 | No      | integer | No         | -          | Records per batch, at most. At least 1.                 |
| - [max_wait_ms](#pipeline_max_wait_ms )               | No      | integer | No         | -          | Milliseconds a batch waits to fill.                     |

### <a name="pipeline_attempt_timeout_ms"></a>3.1. Property `AgentConfig > pipeline > attempt_timeout_ms`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `30000`   |

**Description:** Milliseconds one delivery attempt may take. At least 1.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 1 |

### <a name="pipeline_backoff_max_secs"></a>3.2. Property `AgentConfig > pipeline > backoff_max_secs`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `300`     |

**Description:** Longest wait between attempts, in seconds. At least 1.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 1 |

### <a name="pipeline_heartbeat_secs"></a>3.3. Property `AgentConfig > pipeline > heartbeat_secs`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `300`     |

**Description:** Seconds between heartbeat records. 0 turns them off.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

### <a name="pipeline_max_bytes"></a>3.4. Property `AgentConfig > pipeline > max_bytes`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint`    |
| **Default**  | `1048576` |

**Description:** Bytes per batch, at most (estimated). At least 1.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 1 |

### <a name="pipeline_max_events"></a>3.5. Property `AgentConfig > pipeline > max_events`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint`    |
| **Default**  | `500`     |

**Description:** Records per batch, at most. At least 1.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 1 |

### <a name="pipeline_max_wait_ms"></a>3.6. Property `AgentConfig > pipeline > max_wait_ms`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `5000`    |

**Description:** Milliseconds a batch waits to fill.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

## <a name="sink"></a>4. Property `AgentConfig > sink`

|                           |                     |
| ------------------------- | ------------------- |
| **Type**                  | `combining`         |
| **Required**              | Yes                 |
| **Additional properties** | Any type allowed    |
| **Defined in**            | #/$defs/SinkSection |

**Description:** Where to send it.

| One of(Option)           |
| ------------------------ |
| [item 0](#sink_oneOf_i0) |
| [item 1](#sink_oneOf_i1) |
| [item 2](#sink_oneOf_i2) |
| [item 3](#sink_oneOf_i3) |

### <a name="sink_oneOf_i0"></a>4.1. Property `AgentConfig > sink > oneOf > item 0`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** HTTPS intake.

| Property                                               | Pattern | Type             | Deprecated | Definition             | Title/Description                           |
| ------------------------------------------------------ | ------- | ---------------- | ---------- | ---------------------- | ------------------------------------------- |
| - [body](#sink_oneOf_i0_body )                         | No      | object           | No         | In #/$defs/BodySection | Body layout.                                |
| - [delivered_status](#sink_oneOf_i0_delivered_status ) | No      | array of integer | No         | -                      | Statuses that mean stored, each 200 to 599. |
| + [endpoints](#sink_oneOf_i0_endpoints )               | No      | array            | No         | -                      | Tried in order.                             |
| - [gzip](#sink_oneOf_i0_gzip )                         | No      | boolean          | No         | -                      | Compress request bodies.                    |
| - [headers](#sink_oneOf_i0_headers )                   | No      | object           | No         | -                      | Sent on every request.                      |
| - [proxy](#sink_oneOf_i0_proxy )                       | No      | string           | No         | -                      | \`none\`, \`system\`, or a proxy URL.       |
| - [tls](#sink_oneOf_i0_tls )                           | No      | object           | No         | In #/$defs/TlsSection  | Trust and identity.                         |
| + [type](#sink_oneOf_i0_type )                         | No      | const            | No         | -                      | -                                           |

#### <a name="sink_oneOf_i0_body"></a>4.1.1. Property `AgentConfig > sink > oneOf > item 0 > body`

|                           |                     |
| ------------------------- | ------------------- |
| **Type**                  | `combining`         |
| **Required**              | No                  |
| **Additional properties** | Any type allowed    |
| **Defined in**            | #/$defs/BodySection |

**Description:** Body layout.

| One of(Option)                         |
| -------------------------------------- |
| [item 0](#sink_oneOf_i0_body_oneOf_i0) |
| [item 1](#sink_oneOf_i0_body_oneOf_i1) |
| [item 2](#sink_oneOf_i0_body_oneOf_i2) |

##### <a name="sink_oneOf_i0_body_oneOf_i0"></a>4.1.1.1. Property `AgentConfig > sink > oneOf > item 0 > body > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** `{"events":[...]}`

Specific value: `"events"`

##### <a name="sink_oneOf_i0_body_oneOf_i1"></a>4.1.1.2. Property `AgentConfig > sink > oneOf > item 0 > body > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** `[...]`

Specific value: `"array"`

##### <a name="sink_oneOf_i0_body_oneOf_i2"></a>4.1.1.3. Property `AgentConfig > sink > oneOf > item 0 > body > oneOf > item 2`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** One record per line.

Specific value: `"ndjson"`

#### <a name="sink_oneOf_i0_delivered_status"></a>4.1.2. Property `AgentConfig > sink > oneOf > item 0 > delivered_status`

|              |                    |
| ------------ | ------------------ |
| **Type**     | `array of integer` |
| **Required** | No                 |
| **Default**  | `[200, 201, 204]`  |

**Description:** Statuses that mean stored, each 200 to 599.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                 | Description |
| --------------------------------------------------------------- | ----------- |
| [delivered_status items](#sink_oneOf_i0_delivered_status_items) | -           |

##### <a name="sink_oneOf_i0_delivered_status_items"></a>4.1.2.1. AgentConfig > sink > oneOf > item 0 > delivered_status > delivered_status items

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint16`  |

| Restrictions |            |
| ------------ | ---------- |
| **Minimum**  | &ge; 0     |
| **Maximum**  | &le; 65535 |

#### <a name="sink_oneOf_i0_endpoints"></a>4.1.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints`

|              |         |
| ------------ | ------- |
| **Type**     | `array` |
| **Required** | Yes     |

**Description:** Tried in order.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                   | Description         |
| ------------------------------------------------- | ------------------- |
| [EndpointSection](#sink_oneOf_i0_endpoints_items) | One intake address. |

##### <a name="sink_oneOf_i0_endpoints_items"></a>4.1.3.1. AgentConfig > sink > oneOf > item 0 > endpoints > EndpointSection

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `object`                |
| **Required**              | No                      |
| **Additional properties** | Not allowed             |
| **Defined in**            | #/$defs/EndpointSection |

**Description:** One intake address.

| Property                                       | Pattern | Type   | Deprecated | Definition             | Title/Description                                                    |
| ---------------------------------------------- | ------- | ------ | ---------- | ---------------------- | -------------------------------------------------------------------- |
| - [auth](#sink_oneOf_i0_endpoints_items_auth ) | No      | object | No         | In #/$defs/AuthSection | Credentials.                                                         |
| + [url](#sink_oneOf_i0_endpoints_items_url )   | No      | string | No         | -                      | Full URL. Plain \`http://\` is accepted for a loopback address only. |

###### <a name="sink_oneOf_i0_endpoints_items_auth"></a>4.1.3.1.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth`

|                           |                     |
| ------------------------- | ------------------- |
| **Type**                  | `combining`         |
| **Required**              | No                  |
| **Additional properties** | Any type allowed    |
| **Defined in**            | #/$defs/AuthSection |

**Description:** Credentials.

| One of(Option)                                         |
| ------------------------------------------------------ |
| [item 0](#sink_oneOf_i0_endpoints_items_auth_oneOf_i0) |
| [item 1](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1) |
| [item 2](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2) |

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i0"></a>4.1.3.1.1.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 0`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** None.

| Property                                                     | Pattern | Type  | Deprecated | Definition | Title/Description |
| ------------------------------------------------------------ | ------- | ----- | ---------- | ---------- | ----------------- |
| + [type](#sink_oneOf_i0_endpoints_items_auth_oneOf_i0_type ) | No      | const | No         | -          | -                 |

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i0_type"></a>4.1.3.1.1.1.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 0 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"none"`

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i1"></a>4.1.3.1.1.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** HTTP basic.

| Property                                                                       | Pattern | Type           | Deprecated | Definition | Title/Description                                                                    |
| ------------------------------------------------------------------------------ | ------- | -------------- | ---------- | ---------- | ------------------------------------------------------------------------------------ |
| - [password](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_password )           | No      | string or null | No         | -          | Password. Give this or \`password_file\`.                                            |
| - [password_file](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_password_file ) | No      | string or null | No         | -          | An absolute path to a file holding the password, read at load under the trust check. |
| + [type](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_type )                   | No      | const          | No         | -          | -                                                                                    |
| + [user](#sink_oneOf_i0_endpoints_items_auth_oneOf_i1_user )                   | No      | string         | No         | -          | User name.                                                                           |

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i1_password"></a>4.1.3.1.1.2.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > password`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |
| **Default**  | `null`           |

**Description:** Password. Give this or `password_file`.

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i1_password_file"></a>4.1.3.1.1.2.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > password_file`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |
| **Default**  | `null`           |

**Description:** An absolute path to a file holding the password, read at load under the trust check.

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i1_type"></a>4.1.3.1.1.2.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"basic"`

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i1_user"></a>4.1.3.1.1.2.4. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 1 > user`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** User name.

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i2"></a>4.1.3.1.1.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** Bearer token.

| Property                                                                 | Pattern | Type           | Deprecated | Definition | Title/Description                                                                 |
| ------------------------------------------------------------------------ | ------- | -------------- | ---------- | ---------- | --------------------------------------------------------------------------------- |
| - [token](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2_token )           | No      | string or null | No         | -          | The token. Give this or \`token_file\`.                                           |
| - [token_file](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2_token_file ) | No      | string or null | No         | -          | An absolute path to a file holding the token, read at load under the trust check. |
| + [type](#sink_oneOf_i0_endpoints_items_auth_oneOf_i2_type )             | No      | const          | No         | -          | -                                                                                 |

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i2_token"></a>4.1.3.1.1.3.1. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2 > token`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |
| **Default**  | `null`           |

**Description:** The token. Give this or `token_file`.

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i2_token_file"></a>4.1.3.1.1.3.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2 > token_file`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |
| **Default**  | `null`           |

**Description:** An absolute path to a file holding the token, read at load under the trust check.

###### <a name="sink_oneOf_i0_endpoints_items_auth_oneOf_i2_type"></a>4.1.3.1.1.3.3. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > auth > oneOf > item 2 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"bearer"`

###### <a name="sink_oneOf_i0_endpoints_items_url"></a>4.1.3.1.2. Property `AgentConfig > sink > oneOf > item 0 > endpoints > endpoints items > url`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** Full URL. Plain `http://` is accepted for a loopback address only.

#### <a name="sink_oneOf_i0_gzip"></a>4.1.4. Property `AgentConfig > sink > oneOf > item 0 > gzip`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |
| **Default**  | `true`    |

**Description:** Compress request bodies.

#### <a name="sink_oneOf_i0_headers"></a>4.1.5. Property `AgentConfig > sink > oneOf > item 0 > headers`

|                           |                                                                                                    |
| ------------------------- | -------------------------------------------------------------------------------------------------- |
| **Type**                  | `object`                                                                                           |
| **Required**              | No                                                                                                 |
| **Additional properties** | [Each additional property must conform to the schema](#sink_oneOf_i0_headers_additionalProperties) |
| **Default**               | `{}`                                                                                               |

**Description:** Sent on every request.

| Property                                           | Pattern | Type   | Deprecated | Definition | Title/Description |
| -------------------------------------------------- | ------- | ------ | ---------- | ---------- | ----------------- |
| - [](#sink_oneOf_i0_headers_additionalProperties ) | No      | string | No         | -          | -                 |

##### <a name="sink_oneOf_i0_headers_additionalProperties"></a>4.1.5.1. Property `AgentConfig > sink > oneOf > item 0 > headers > additionalProperties`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

#### <a name="sink_oneOf_i0_proxy"></a>4.1.6. Property `AgentConfig > sink > oneOf > item 0 > proxy`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |
| **Default**  | `"none"` |

**Description:** `none`, `system`, or a proxy URL.

#### <a name="sink_oneOf_i0_tls"></a>4.1.7. Property `AgentConfig > sink > oneOf > item 0 > tls`

|                           |                    |
| ------------------------- | ------------------ |
| **Type**                  | `object`           |
| **Required**              | No                 |
| **Additional properties** | Not allowed        |
| **Defined in**            | #/$defs/TlsSection |

**Description:** Trust and identity.

| Property                                                 | Pattern | Type            | Deprecated | Definition | Title/Description                                                                   |
| -------------------------------------------------------- | ------- | --------------- | ---------- | ---------- | ----------------------------------------------------------------------------------- |
| - [client_identity](#sink_oneOf_i0_tls_client_identity ) | No      | string or null  | No         | -          | Absolute path of a PEM file with a client certificate chain and key.                |
| - [exclusive](#sink_oneOf_i0_tls_exclusive )             | No      | boolean         | No         | -          | Trust only \`extra_ca\`, which then needs at least one file.                        |
| - [extra_ca](#sink_oneOf_i0_tls_extra_ca )               | No      | array of string | No         | -          | Absolute paths of PEM files with roots added to the OS's. Each holds a certificate. |

##### <a name="sink_oneOf_i0_tls_client_identity"></a>4.1.7.1. Property `AgentConfig > sink > oneOf > item 0 > tls > client_identity`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |

**Description:** Absolute path of a PEM file with a client certificate chain and key.

##### <a name="sink_oneOf_i0_tls_exclusive"></a>4.1.7.2. Property `AgentConfig > sink > oneOf > item 0 > tls > exclusive`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |
| **Default**  | `false`   |

**Description:** Trust only `extra_ca`, which then needs at least one file.

##### <a name="sink_oneOf_i0_tls_extra_ca"></a>4.1.7.3. Property `AgentConfig > sink > oneOf > item 0 > tls > extra_ca`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Absolute paths of PEM files with roots added to the OS's. Each holds a certificate.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                     | Description |
| --------------------------------------------------- | ----------- |
| [extra_ca items](#sink_oneOf_i0_tls_extra_ca_items) | -           |

###### <a name="sink_oneOf_i0_tls_extra_ca_items"></a>4.1.7.3.1. AgentConfig > sink > oneOf > item 0 > tls > extra_ca > extra_ca items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

#### <a name="sink_oneOf_i0_type"></a>4.1.8. Property `AgentConfig > sink > oneOf > item 0 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"http"`

### <a name="sink_oneOf_i1"></a>4.2. Property `AgentConfig > sink > oneOf > item 1`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** Syslog over TLS or TCP.

| Property                                                 | Pattern | Type    | Deprecated | Definition                         | Title/Description                                           |
| -------------------------------------------------------- | ------- | ------- | ---------- | ---------------------------------- | ----------------------------------------------------------- |
| + [address](#sink_oneOf_i1_address )                     | No      | string  | No         | -                                  | \`host:port\`.                                              |
| - [facility](#sink_oneOf_i1_facility )                   | No      | integer | No         | -                                  | Syslog facility, 0 to 23. Defaults to 16, local0.           |
| - [max_message_bytes](#sink_oneOf_i1_max_message_bytes ) | No      | integer | No         | -                                  | A longer message is rejected rather than cut. At least 480. |
| - [tls](#sink_oneOf_i1_tls )                             | No      | object  | No         | Same as [tls](#sink_oneOf_i0_tls ) | Trust and identity, for \`tls\`.                            |
| - [transport](#sink_oneOf_i1_transport )                 | No      | object  | No         | In #/$defs/SyslogTransport         | \`tls\` or \`tcp\`.                                         |
| + [type](#sink_oneOf_i1_type )                           | No      | const   | No         | -                                  | -                                                           |

#### <a name="sink_oneOf_i1_address"></a>4.2.1. Property `AgentConfig > sink > oneOf > item 1 > address`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** `host:port`.

#### <a name="sink_oneOf_i1_facility"></a>4.2.2. Property `AgentConfig > sink > oneOf > item 1 > facility`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint8`   |
| **Default**  | `16`      |

**Description:** Syslog facility, 0 to 23. Defaults to 16, local0.

| Restrictions |         |
| ------------ | ------- |
| **Minimum**  | &ge; 0  |
| **Maximum**  | &le; 23 |

#### <a name="sink_oneOf_i1_max_message_bytes"></a>4.2.3. Property `AgentConfig > sink > oneOf > item 1 > max_message_bytes`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint`    |
| **Default**  | `65536`   |

**Description:** A longer message is rejected rather than cut. At least 480.

| Restrictions |          |
| ------------ | -------- |
| **Minimum**  | &ge; 480 |

#### <a name="sink_oneOf_i1_tls"></a>4.2.4. Property `AgentConfig > sink > oneOf > item 1 > tls`

|                           |                           |
| ------------------------- | ------------------------- |
| **Type**                  | `object`                  |
| **Required**              | No                        |
| **Additional properties** | Not allowed               |
| **Same definition as**    | [tls](#sink_oneOf_i0_tls) |

**Description:** Trust and identity, for `tls`.

#### <a name="sink_oneOf_i1_transport"></a>4.2.5. Property `AgentConfig > sink > oneOf > item 1 > transport`

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `combining`             |
| **Required**              | No                      |
| **Additional properties** | Any type allowed        |
| **Defined in**            | #/$defs/SyslogTransport |

**Description:** `tls` or `tcp`.

| One of(Option)                              |
| ------------------------------------------- |
| [item 0](#sink_oneOf_i1_transport_oneOf_i0) |
| [item 1](#sink_oneOf_i1_transport_oneOf_i1) |

##### <a name="sink_oneOf_i1_transport_oneOf_i0"></a>4.2.5.1. Property `AgentConfig > sink > oneOf > item 1 > transport > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** TLS, the same trust rules as the HTTPS sink.

Specific value: `"tls"`

##### <a name="sink_oneOf_i1_transport_oneOf_i1"></a>4.2.5.2. Property `AgentConfig > sink > oneOf > item 1 > transport > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** Plain TCP.

Specific value: `"tcp"`

#### <a name="sink_oneOf_i1_type"></a>4.2.6. Property `AgentConfig > sink > oneOf > item 1 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"syslog"`

### <a name="sink_oneOf_i2"></a>4.3. Property `AgentConfig > sink > oneOf > item 2`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** gRPC, Vector's `PushEvents` protocol, to a receiver on this machine.

| Property                                                   | Pattern | Type    | Deprecated | Definition | Title/Description                                                                                  |
| ---------------------------------------------------------- | ------- | ------- | ---------- | ---------- | -------------------------------------------------------------------------------------------------- |
| - [connect_timeout_ms](#sink_oneOf_i2_connect_timeout_ms ) | No      | integer | No         | -          | How long a dial may take. At least 100.                                                            |
| + [type](#sink_oneOf_i2_type )                             | No      | const   | No         | -          | -                                                                                                  |
| + [url](#sink_oneOf_i2_url )                               | No      | string  | No         | -          | \`http://\` and a loopback host, such as \`http://127.0.0.1:6000\`. TLS is not supported<br />yet. |

#### <a name="sink_oneOf_i2_connect_timeout_ms"></a>4.3.1. Property `AgentConfig > sink > oneOf > item 2 > connect_timeout_ms`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `10000`   |

**Description:** How long a dial may take. At least 100.

| Restrictions |          |
| ------------ | -------- |
| **Minimum**  | &ge; 100 |

#### <a name="sink_oneOf_i2_type"></a>4.3.2. Property `AgentConfig > sink > oneOf > item 2 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"grpc"`

#### <a name="sink_oneOf_i2_url"></a>4.3.3. Property `AgentConfig > sink > oneOf > item 2 > url`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** `http://` and a loopback host, such as `http://127.0.0.1:6000`. TLS is not supported
yet.

### <a name="sink_oneOf_i3"></a>4.4. Property `AgentConfig > sink > oneOf > item 3`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** NDJSON file.

| Property                                 | Pattern | Type    | Deprecated | Definition | Title/Description            |
| ---------------------------------------- | ------- | ------- | ---------- | ---------- | ---------------------------- |
| - [keep](#sink_oneOf_i3_keep )           | No      | integer | No         | -          | Rotated files kept.          |
| - [max_bytes](#sink_oneOf_i3_max_bytes ) | No      | integer | No         | -          | Rotate past this size.       |
| + [path](#sink_oneOf_i3_path )           | No      | string  | No         | -          | Live file, an absolute path. |
| + [type](#sink_oneOf_i3_type )           | No      | const   | No         | -          | -                            |

#### <a name="sink_oneOf_i3_keep"></a>4.4.1. Property `AgentConfig > sink > oneOf > item 3 > keep`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint32`  |
| **Default**  | `5`       |

**Description:** Rotated files kept.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

#### <a name="sink_oneOf_i3_max_bytes"></a>4.4.2. Property `AgentConfig > sink > oneOf > item 3 > max_bytes`

|              |             |
| ------------ | ----------- |
| **Type**     | `integer`   |
| **Required** | No          |
| **Format**   | `uint64`    |
| **Default**  | `104857600` |

**Description:** Rotate past this size.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

#### <a name="sink_oneOf_i3_path"></a>4.4.3. Property `AgentConfig > sink > oneOf > item 3 > path`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** Live file, an absolute path.

#### <a name="sink_oneOf_i3_type"></a>4.4.4. Property `AgentConfig > sink > oneOf > item 3 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"file"`

## <a name="sources"></a>5. Property `AgentConfig > sources`

|              |                 |
| ------------ | --------------- |
| **Type**     | `array or null` |
| **Required** | No              |

**Description:** What to read. Left out, the platform detects what this host has.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be | Description |
| ------------------------------- | ----------- |
| [SourceSection](#sources_items) | One source. |

### <a name="sources_items"></a>5.1. AgentConfig > sources > SourceSection

|                           |                       |
| ------------------------- | --------------------- |
| **Type**                  | `combining`           |
| **Required**              | No                    |
| **Additional properties** | Any type allowed      |
| **Defined in**            | #/$defs/SourceSection |

**Description:** One source.

| One of(Option)                    |
| --------------------------------- |
| [item 0](#sources_items_oneOf_i0) |
| [item 1](#sources_items_oneOf_i1) |
| [item 2](#sources_items_oneOf_i2) |

#### <a name="sources_items_oneOf_i0"></a>5.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** Tail files.

| Property                                                            | Pattern | Type            | Deprecated | Definition                 | Title/Description                                                                                                                                                                                                                                             |
| ------------------------------------------------------------------- | ------- | --------------- | ---------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| - [clean_removed_secs](#sources_items_oneOf_i0_clean_removed_secs ) | No      | integer         | No         | -                          | The stored position of a file missing for this many seconds is dropped.                                                                                                                                                                                       |
| - [encoding](#sources_items_oneOf_i0_encoding )                     | No      | object          | No         | In #/$defs/EncodingSection | How file contents are decoded.                                                                                                                                                                                                                                |
| - [exclude](#sources_items_oneOf_i0_exclude )                       | No      | array of string | No         | -                          | Drop lines matching any of these.                                                                                                                                                                                                                             |
| - [follow_symlinks](#sources_items_oneOf_i0_follow_symlinks )       | No      | boolean         | No         | -                          | Read through symbolic links. Off, so a user who can write a log directory cannot<br />point the agent at a file only the service account can read.                                                                                                            |
| - [format](#sources_items_oneOf_i0_format )                         | No      | object          | No         | In #/$defs/FormatSection   | How a record is split into fields. \`plain\` (the default) leaves the line as the<br />message. \`w3c\` reads the \`#Fields:\` lines of IIS style logs. \`csv\` splits RFC 4180<br />lines. Both add \`event.fields\` and keep the line as \`event.message\`. |
| - [identity](#sources_items_oneOf_i0_identity )                     | No      | object          | No         | In #/$defs/IdentitySection | How a file is told apart from others across renames.                                                                                                                                                                                                          |
| - [ignore_older_secs](#sources_items_oneOf_i0_ignore_older_secs )   | No      | integer or null | No         | -                          | A file with no stored position, unmodified for this many seconds, is not read.                                                                                                                                                                                |
| - [include](#sources_items_oneOf_i0_include )                       | No      | array of string | No         | -                          | Keep only lines matching one of these, when any are given.                                                                                                                                                                                                    |
| - [max_line_bytes](#sources_items_oneOf_i0_max_line_bytes )         | No      | integer         | No         | -                          | Longer lines are cut to this many bytes. At least 2.                                                                                                                                                                                                          |
| - [multiline](#sources_items_oneOf_i0_multiline )                   | No      | Combination     | No         | -                          | Joins lines into records, for stack traces and other entries that span lines. Left<br />out, every line is a record.                                                                                                                                          |
| + [name](#sources_items_oneOf_i0_name )                             | No      | string          | No         | -                          | Unique among sources.                                                                                                                                                                                                                                         |
| + [paths](#sources_items_oneOf_i0_paths )                           | No      | array of string | No         | -                          | Glob patterns.                                                                                                                                                                                                                                                |
| - [poll_ms](#sources_items_oneOf_i0_poll_ms )                       | No      | integer         | No         | -                          | Milliseconds between reads of the files already found. At least 10.                                                                                                                                                                                           |
| - [scan_ms](#sources_items_oneOf_i0_scan_ms )                       | No      | integer         | No         | -                          | Milliseconds between listings of \`paths\` for new files. At least 10 and \`poll_ms\`.                                                                                                                                                                        |
| - [start](#sources_items_oneOf_i0_start )                           | No      | object          | No         | In #/$defs/StartSection    | Where a file found at the first listing, with no stored position, starts. A file<br />that appears later is read from its first byte.                                                                                                                         |
| + [type](#sources_items_oneOf_i0_type )                             | No      | const           | No         | -                          | -                                                                                                                                                                                                                                                             |

##### <a name="sources_items_oneOf_i0_clean_removed_secs"></a>5.1.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > clean_removed_secs`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `259200`  |

**Description:** The stored position of a file missing for this many seconds is dropped.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

##### <a name="sources_items_oneOf_i0_encoding"></a>5.1.1.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding`

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `combining`             |
| **Required**              | No                      |
| **Additional properties** | Any type allowed        |
| **Defined in**            | #/$defs/EncodingSection |

**Description:** How file contents are decoded.

| One of(Option)                                      |
| --------------------------------------------------- |
| [item 0](#sources_items_oneOf_i0_encoding_oneOf_i0) |
| [item 1](#sources_items_oneOf_i0_encoding_oneOf_i1) |
| [item 2](#sources_items_oneOf_i0_encoding_oneOf_i2) |
| [item 3](#sources_items_oneOf_i0_encoding_oneOf_i3) |

###### <a name="sources_items_oneOf_i0_encoding_oneOf_i0"></a>5.1.1.2.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** From the byte order mark, else UTF-8.

Specific value: `"auto"`

###### <a name="sources_items_oneOf_i0_encoding_oneOf_i1"></a>5.1.1.2.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** UTF-8.

Specific value: `"utf-8"`

###### <a name="sources_items_oneOf_i0_encoding_oneOf_i2"></a>5.1.1.2.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 2`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** UTF-16, little-endian.

Specific value: `"utf-16le"`

###### <a name="sources_items_oneOf_i0_encoding_oneOf_i3"></a>5.1.1.2.4. Property `AgentConfig > sources > sources items > oneOf > item 0 > encoding > oneOf > item 3`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** UTF-16, big-endian.

Specific value: `"utf-16be"`

##### <a name="sources_items_oneOf_i0_exclude"></a>5.1.1.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > exclude`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Drop lines matching any of these.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                        | Description |
| ------------------------------------------------------ | ----------- |
| [exclude items](#sources_items_oneOf_i0_exclude_items) | -           |

###### <a name="sources_items_oneOf_i0_exclude_items"></a>5.1.1.3.1. AgentConfig > sources > sources items > oneOf > item 0 > exclude > exclude items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

##### <a name="sources_items_oneOf_i0_follow_symlinks"></a>5.1.1.4. Property `AgentConfig > sources > sources items > oneOf > item 0 > follow_symlinks`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |
| **Default**  | `false`   |

**Description:** Read through symbolic links. Off, so a user who can write a log directory cannot
point the agent at a file only the service account can read.

##### <a name="sources_items_oneOf_i0_format"></a>5.1.1.5. Property `AgentConfig > sources > sources items > oneOf > item 0 > format`

|                           |                       |
| ------------------------- | --------------------- |
| **Type**                  | `combining`           |
| **Required**              | No                    |
| **Additional properties** | Any type allowed      |
| **Defined in**            | #/$defs/FormatSection |

**Description:** How a record is split into fields. `plain` (the default) leaves the line as the
message. `w3c` reads the `#Fields:` lines of IIS style logs. `csv` splits RFC 4180
lines. Both add `event.fields` and keep the line as `event.message`.

| One of(Option)                                    |
| ------------------------------------------------- |
| [item 0](#sources_items_oneOf_i0_format_oneOf_i0) |
| [item 1](#sources_items_oneOf_i0_format_oneOf_i1) |
| [item 2](#sources_items_oneOf_i0_format_oneOf_i2) |

###### <a name="sources_items_oneOf_i0_format_oneOf_i0"></a>5.1.1.5.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** No fields: the line is the message.

Specific value: `"plain"`

###### <a name="sources_items_oneOf_i0_format_oneOf_i1"></a>5.1.1.5.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** W3C extended log format: `#Fields:` names the fields, wherever one appears, and the
other `#` lines are skipped. A `-` value is empty.

Specific value: `"w3c"`

###### <a name="sources_items_oneOf_i0_format_oneOf_i2"></a>5.1.1.5.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** RFC 4180 lines.

| Property                                              | Pattern | Type   | Deprecated | Definition            | Title/Description |
| ----------------------------------------------------- | ------- | ------ | ---------- | --------------------- | ----------------- |
| + [csv](#sources_items_oneOf_i0_format_oneOf_i2_csv ) | No      | object | No         | In #/$defs/CsvSection | CSV settings.     |

###### <a name="sources_items_oneOf_i0_format_oneOf_i2_csv"></a>5.1.1.5.3.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv`

|                           |                    |
| ------------------------- | ------------------ |
| **Type**                  | `object`           |
| **Required**              | Yes                |
| **Additional properties** | Not allowed        |
| **Defined in**            | #/$defs/CsvSection |

**Description:** CSV settings.

| Property                                                          | Pattern | Type            | Deprecated | Definition | Title/Description                                                                                                          |
| ----------------------------------------------------------------- | ------- | --------------- | ---------- | ---------- | -------------------------------------------------------------------------------------------------------------------------- |
| - [columns](#sources_items_oneOf_i0_format_oneOf_i2_csv_columns ) | No      | array of string | No         | -          | The field names, in place of a header line. Needed when \`header\` is \`false\`, and not<br />allowed when it is \`true\`. |
| - [header](#sources_items_oneOf_i0_format_oneOf_i2_csv_header )   | No      | boolean         | No         | -          | The first line of each file holds the field names. With \`false\`, \`columns\` names them.                                 |

###### <a name="sources_items_oneOf_i0_format_oneOf_i2_csv_columns"></a>5.1.1.5.3.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv > columns`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** The field names, in place of a header line. Needed when `header` is `false`, and not
allowed when it is `true`.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                            | Description |
| -------------------------------------------------------------------------- | ----------- |
| [columns items](#sources_items_oneOf_i0_format_oneOf_i2_csv_columns_items) | -           |

###### <a name="sources_items_oneOf_i0_format_oneOf_i2_csv_columns_items"></a>5.1.1.5.3.1.1.1. AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv > columns > columns items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

###### <a name="sources_items_oneOf_i0_format_oneOf_i2_csv_header"></a>5.1.1.5.3.1.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > format > oneOf > item 2 > csv > header`

|              |           |
| ------------ | --------- |
| **Type**     | `boolean` |
| **Required** | No        |
| **Default**  | `true`    |

**Description:** The first line of each file holds the field names. With `false`, `columns` names them.

##### <a name="sources_items_oneOf_i0_identity"></a>5.1.1.6. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity`

|                           |                         |
| ------------------------- | ----------------------- |
| **Type**                  | `combining`             |
| **Required**              | No                      |
| **Additional properties** | Any type allowed        |
| **Defined in**            | #/$defs/IdentitySection |

**Description:** How a file is told apart from others across renames.

| One of(Option)                                      |
| --------------------------------------------------- |
| [item 0](#sources_items_oneOf_i0_identity_oneOf_i0) |
| [item 1](#sources_items_oneOf_i0_identity_oneOf_i1) |
| [item 2](#sources_items_oneOf_i0_identity_oneOf_i2) |

###### <a name="sources_items_oneOf_i0_identity_oneOf_i0"></a>5.1.1.6.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** `fingerprint` on Windows and network file systems, `native` elsewhere.

Specific value: `"auto"`

###### <a name="sources_items_oneOf_i0_identity_oneOf_i1"></a>5.1.1.6.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** Device and inode, or volume and file index.

Specific value: `"native"`

###### <a name="sources_items_oneOf_i0_identity_oneOf_i2"></a>5.1.1.6.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > identity > oneOf > item 2`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** A hash of the first 1024 bytes.

Specific value: `"fingerprint"`

##### <a name="sources_items_oneOf_i0_ignore_older_secs"></a>5.1.1.7. Property `AgentConfig > sources > sources items > oneOf > item 0 > ignore_older_secs`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `integer or null` |
| **Required** | No                |
| **Format**   | `uint64`          |
| **Default**  | `null`            |

**Description:** A file with no stored position, unmodified for this many seconds, is not read.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 0 |

##### <a name="sources_items_oneOf_i0_include"></a>5.1.1.8. Property `AgentConfig > sources > sources items > oneOf > item 0 > include`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Keep only lines matching one of these, when any are given.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                        | Description |
| ------------------------------------------------------ | ----------- |
| [include items](#sources_items_oneOf_i0_include_items) | -           |

###### <a name="sources_items_oneOf_i0_include_items"></a>5.1.1.8.1. AgentConfig > sources > sources items > oneOf > item 0 > include > include items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

##### <a name="sources_items_oneOf_i0_max_line_bytes"></a>5.1.1.9. Property `AgentConfig > sources > sources items > oneOf > item 0 > max_line_bytes`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint`    |
| **Default**  | `1048576` |

**Description:** Longer lines are cut to this many bytes. At least 2.

| Restrictions |        |
| ------------ | ------ |
| **Minimum**  | &ge; 2 |

##### <a name="sources_items_oneOf_i0_multiline"></a>5.1.1.10. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline`

|                           |                  |
| ------------------------- | ---------------- |
| **Type**                  | `combining`      |
| **Required**              | No               |
| **Additional properties** | Any type allowed |

**Description:** Joins lines into records, for stack traces and other entries that span lines. Left
out, every line is a record.

| Any of(Option)                                                 |
| -------------------------------------------------------------- |
| [MultilineSection](#sources_items_oneOf_i0_multiline_anyOf_i0) |
| [item 1](#sources_items_oneOf_i0_multiline_anyOf_i1)           |

###### <a name="sources_items_oneOf_i0_multiline_anyOf_i0"></a>5.1.1.10.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > MultilineSection`

|                           |                          |
| ------------------------- | ------------------------ |
| **Type**                  | `object`                 |
| **Required**              | No                       |
| **Additional properties** | Not allowed              |
| **Defined in**            | #/$defs/MultilineSection |

**Description:** Lines joined into one record. A line matching `start` begins a record, and the lines after
it that do not match join it.

A record is cut to the source's `max_line_bytes`, with `truncated` set. One held in memory
keeps the stored position at its first line, so a restart sends it whole.

| Property                                                                 | Pattern | Type    | Deprecated | Definition | Title/Description                                                                                                  |
| ------------------------------------------------------------------------ | ------- | ------- | ---------- | ---------- | ------------------------------------------------------------------------------------------------------------------ |
| - [max_lines](#sources_items_oneOf_i0_multiline_anyOf_i0_max_lines )     | No      | integer | No         | -          | Most lines in one record, from 1 to 100000. The record is sent at that many and the<br />next line begins another. |
| - [max_wait_ms](#sources_items_oneOf_i0_multiline_anyOf_i0_max_wait_ms ) | No      | integer | No         | -          | Milliseconds with no further line after which the record is sent. At least 10.                                     |
| + [start](#sources_items_oneOf_i0_multiline_anyOf_i0_start )             | No      | string  | No         | -          | A regular expression. A line that matches begins a record.                                                         |

###### <a name="sources_items_oneOf_i0_multiline_anyOf_i0_max_lines"></a>5.1.1.10.1.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 0 > max_lines`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint`    |
| **Default**  | `500`     |

**Description:** Most lines in one record, from 1 to 100000. The record is sent at that many and the
next line begins another.

| Restrictions |             |
| ------------ | ----------- |
| **Minimum**  | &ge; 1      |
| **Maximum**  | &le; 100000 |

###### <a name="sources_items_oneOf_i0_multiline_anyOf_i0_max_wait_ms"></a>5.1.1.10.1.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 0 > max_wait_ms`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `1000`    |

**Description:** Milliseconds with no further line after which the record is sent. At least 10.

| Restrictions |         |
| ------------ | ------- |
| **Minimum**  | &ge; 10 |

###### <a name="sources_items_oneOf_i0_multiline_anyOf_i0_start"></a>5.1.1.10.1.3. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 0 > start`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** A regular expression. A line that matches begins a record.

###### <a name="sources_items_oneOf_i0_multiline_anyOf_i1"></a>5.1.1.10.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > multiline > anyOf > item 1`

|              |        |
| ------------ | ------ |
| **Type**     | `null` |
| **Required** | No     |

##### <a name="sources_items_oneOf_i0_name"></a>5.1.1.11. Property `AgentConfig > sources > sources items > oneOf > item 0 > name`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** Unique among sources.

##### <a name="sources_items_oneOf_i0_paths"></a>5.1.1.12. Property `AgentConfig > sources > sources items > oneOf > item 0 > paths`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | Yes               |

**Description:** Glob patterns.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                    | Description |
| -------------------------------------------------- | ----------- |
| [paths items](#sources_items_oneOf_i0_paths_items) | -           |

###### <a name="sources_items_oneOf_i0_paths_items"></a>5.1.1.12.1. AgentConfig > sources > sources items > oneOf > item 0 > paths > paths items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

##### <a name="sources_items_oneOf_i0_poll_ms"></a>5.1.1.13. Property `AgentConfig > sources > sources items > oneOf > item 0 > poll_ms`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `1000`    |

**Description:** Milliseconds between reads of the files already found. At least 10.

| Restrictions |         |
| ------------ | ------- |
| **Minimum**  | &ge; 10 |

##### <a name="sources_items_oneOf_i0_scan_ms"></a>5.1.1.14. Property `AgentConfig > sources > sources items > oneOf > item 0 > scan_ms`

|              |           |
| ------------ | --------- |
| **Type**     | `integer` |
| **Required** | No        |
| **Format**   | `uint64`  |
| **Default**  | `10000`   |

**Description:** Milliseconds between listings of `paths` for new files. At least 10 and `poll_ms`.

| Restrictions |         |
| ------------ | ------- |
| **Minimum**  | &ge; 10 |

##### <a name="sources_items_oneOf_i0_start"></a>5.1.1.15. Property `AgentConfig > sources > sources items > oneOf > item 0 > start`

|                           |                      |
| ------------------------- | -------------------- |
| **Type**                  | `combining`          |
| **Required**              | No                   |
| **Additional properties** | Any type allowed     |
| **Defined in**            | #/$defs/StartSection |

**Description:** Where a file found at the first listing, with no stored position, starts. A file
that appears later is read from its first byte.

| One of(Option)                                   |
| ------------------------------------------------ |
| [item 0](#sources_items_oneOf_i0_start_oneOf_i0) |
| [item 1](#sources_items_oneOf_i0_start_oneOf_i1) |

###### <a name="sources_items_oneOf_i0_start_oneOf_i0"></a>5.1.1.15.1. Property `AgentConfig > sources > sources items > oneOf > item 0 > start > oneOf > item 0`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** At its current end.

Specific value: `"now"`

###### <a name="sources_items_oneOf_i0_start_oneOf_i1"></a>5.1.1.15.2. Property `AgentConfig > sources > sources items > oneOf > item 0 > start > oneOf > item 1`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | No      |

**Description:** At its first event.

Specific value: `"oldest"`

##### <a name="sources_items_oneOf_i0_type"></a>5.1.1.16. Property `AgentConfig > sources > sources items > oneOf > item 0 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"file"`

#### <a name="sources_items_oneOf_i1"></a>5.1.2. Property `AgentConfig > sources > sources items > oneOf > item 1`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** Windows Event Log channels.

| Property                                                          | Pattern | Type            | Deprecated | Definition                                      | Title/Description                                                           |
| ----------------------------------------------------------------- | ------- | --------------- | ---------- | ----------------------------------------------- | --------------------------------------------------------------------------- |
| - [channel](#sources_items_oneOf_i1_channel )                     | No      | string or null  | No         | -                                               | One channel, with \`query\` as its \`XPath\` filter.                        |
| + [name](#sources_items_oneOf_i1_name )                           | No      | string          | No         | -                                               | Unique among sources.                                                       |
| - [optional_channels](#sources_items_oneOf_i1_optional_channels ) | No      | array of string | No         | -                                               | Channels a host may lack without it being an error.                         |
| - [query](#sources_items_oneOf_i1_query )                         | No      | string or null  | No         | -                                               | \`XPath\` filter for \`channel\`.                                           |
| - [query_list](#sources_items_oneOf_i1_query_list )               | No      | string or null  | No         | -                                               | A WEF-format \`QueryList\` file, in place of \`channel\`. An absolute path. |
| - [start](#sources_items_oneOf_i1_start )                         | No      | object          | No         | Same as [start](#sources_items_oneOf_i0_start ) | Where a new channel starts.                                                 |
| + [type](#sources_items_oneOf_i1_type )                           | No      | const           | No         | -                                               | -                                                                           |

##### <a name="sources_items_oneOf_i1_channel"></a>5.1.2.1. Property `AgentConfig > sources > sources items > oneOf > item 1 > channel`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |

**Description:** One channel, with `query` as its `XPath` filter.

##### <a name="sources_items_oneOf_i1_name"></a>5.1.2.2. Property `AgentConfig > sources > sources items > oneOf > item 1 > name`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** Unique among sources.

##### <a name="sources_items_oneOf_i1_optional_channels"></a>5.1.2.3. Property `AgentConfig > sources > sources items > oneOf > item 1 > optional_channels`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Channels a host may lack without it being an error.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                                            | Description |
| -------------------------------------------------------------------------- | ----------- |
| [optional_channels items](#sources_items_oneOf_i1_optional_channels_items) | -           |

###### <a name="sources_items_oneOf_i1_optional_channels_items"></a>5.1.2.3.1. AgentConfig > sources > sources items > oneOf > item 1 > optional_channels > optional_channels items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

##### <a name="sources_items_oneOf_i1_query"></a>5.1.2.4. Property `AgentConfig > sources > sources items > oneOf > item 1 > query`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |

**Description:** `XPath` filter for `channel`.

##### <a name="sources_items_oneOf_i1_query_list"></a>5.1.2.5. Property `AgentConfig > sources > sources items > oneOf > item 1 > query_list`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |

**Description:** A WEF-format `QueryList` file, in place of `channel`. An absolute path.

##### <a name="sources_items_oneOf_i1_start"></a>5.1.2.6. Property `AgentConfig > sources > sources items > oneOf > item 1 > start`

|                           |                                        |
| ------------------------- | -------------------------------------- |
| **Type**                  | `combining`                            |
| **Required**              | No                                     |
| **Additional properties** | Any type allowed                       |
| **Same definition as**    | [start](#sources_items_oneOf_i0_start) |

**Description:** Where a new channel starts.

##### <a name="sources_items_oneOf_i1_type"></a>5.1.2.7. Property `AgentConfig > sources > sources items > oneOf > item 1 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"windows_event_log"`

#### <a name="sources_items_oneOf_i2"></a>5.1.3. Property `AgentConfig > sources > sources items > oneOf > item 2`

|                           |             |
| ------------------------- | ----------- |
| **Type**                  | `object`    |
| **Required**              | No          |
| **Additional properties** | Not allowed |

**Description:** The systemd journal.

| Property                                      | Pattern | Type            | Deprecated | Definition                                      | Title/Description                                                                                                                                                                                         |
| --------------------------------------------- | ------- | --------------- | ---------- | ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| - [matches](#sources_items_oneOf_i2_matches ) | No      | array of string | No         | -                                               | Journal field matches, each \`FIELD=value\` such as \`_SYSTEMD_UNIT=sshd.service\`. An<br />entry is read when it fits any of them. With no \`matches\` and no \`units\`, the whole<br />journal is read. |
| + [name](#sources_items_oneOf_i2_name )       | No      | string          | No         | -                                               | Unique among sources.                                                                                                                                                                                     |
| - [start](#sources_items_oneOf_i2_start )     | No      | object          | No         | Same as [start](#sources_items_oneOf_i0_start ) | Where the journal is read from when no position is stored.                                                                                                                                                |
| + [type](#sources_items_oneOf_i2_type )       | No      | const           | No         | -                                               | -                                                                                                                                                                                                         |
| - [units](#sources_items_oneOf_i2_units )     | No      | array of string | No         | -                                               | Unit names, a shorthand for \`_SYSTEMD_UNIT=<unit>\` matches. A name with no \`.\` is a<br />service: \`sshd\` is \`sshd.service\`.                                                                       |

##### <a name="sources_items_oneOf_i2_matches"></a>5.1.3.1. Property `AgentConfig > sources > sources items > oneOf > item 2 > matches`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Journal field matches, each `FIELD=value` such as `_SYSTEMD_UNIT=sshd.service`. An
entry is read when it fits any of them. With no `matches` and no `units`, the whole
journal is read.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                        | Description |
| ------------------------------------------------------ | ----------- |
| [matches items](#sources_items_oneOf_i2_matches_items) | -           |

###### <a name="sources_items_oneOf_i2_matches_items"></a>5.1.3.1.1. AgentConfig > sources > sources items > oneOf > item 2 > matches > matches items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

##### <a name="sources_items_oneOf_i2_name"></a>5.1.3.2. Property `AgentConfig > sources > sources items > oneOf > item 2 > name`

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | Yes      |

**Description:** Unique among sources.

##### <a name="sources_items_oneOf_i2_start"></a>5.1.3.3. Property `AgentConfig > sources > sources items > oneOf > item 2 > start`

|                           |                                        |
| ------------------------- | -------------------------------------- |
| **Type**                  | `combining`                            |
| **Required**              | No                                     |
| **Additional properties** | Any type allowed                       |
| **Same definition as**    | [start](#sources_items_oneOf_i0_start) |

**Description:** Where the journal is read from when no position is stored.

##### <a name="sources_items_oneOf_i2_type"></a>5.1.3.4. Property `AgentConfig > sources > sources items > oneOf > item 2 > type`

|              |         |
| ------------ | ------- |
| **Type**     | `const` |
| **Required** | Yes     |

Specific value: `"journald"`

##### <a name="sources_items_oneOf_i2_units"></a>5.1.3.5. Property `AgentConfig > sources > sources items > oneOf > item 2 > units`

|              |                   |
| ------------ | ----------------- |
| **Type**     | `array of string` |
| **Required** | No                |
| **Default**  | `[]`              |

**Description:** Unit names, a shorthand for `_SYSTEMD_UNIT=<unit>` matches. A name with no `.` is a
service: `sshd` is `sshd.service`.

|                      | Array restrictions |
| -------------------- | ------------------ |
| **Min items**        | N/A                |
| **Max items**        | N/A                |
| **Items unicity**    | False              |
| **Additional items** | False              |
| **Tuple validation** | See below          |

| Each item of this array must be                    | Description |
| -------------------------------------------------- | ----------- |
| [units items](#sources_items_oneOf_i2_units_items) | -           |

###### <a name="sources_items_oneOf_i2_units_items"></a>5.1.3.5.1. AgentConfig > sources > sources items > oneOf > item 2 > units > units items

|              |          |
| ------------ | -------- |
| **Type**     | `string` |
| **Required** | No       |

## <a name="state_dir"></a>6. Property `AgentConfig > state_dir`

|              |                  |
| ------------ | ---------------- |
| **Type**     | `string or null` |
| **Required** | No               |
| **Default**  | `null`           |

**Description:** Cursors and the reject file live here, an absolute path. Defaults to the platform's state directory.

----------------------------------------------------------------------------------------------------------------------------
Generated using [json-schema-for-humans](https://github.com/coveooss/json-schema-for-humans)
