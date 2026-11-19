use std::collections::{BTreeMap, BTreeSet};

use url::Url;

use dh_core::ids::EngagementId;
use dh_core::types::{AssetKind, Endpoint, Lead, LeadKind, Param, ParamLocation};
use dh_store::{Store, StoreError};

/// Converts route/form/link leads into concrete endpoint rows so the probe
/// matrix and graph have something to operate on. This is deterministic and
/// only records routes that were actually observed by recon.
///
/// Route leads create the endpoint; parameter leads observed separately by the
/// AST pass (for example a JSON body key from a `fetch()` call) are merged into
/// the endpoint afterwards. Body parameters are recorded twice, as form and
/// JSON, because the encoder is not observable from the client side.
pub fn materialize_route_leads(
    store: &Store,
    engagement_id: EngagementId,
    base: &Url,
    leads: &[Lead],
) -> Result<usize, StoreError> {
    let mut created = 0;
    let mut route_methods: BTreeMap<String, String> = BTreeMap::new();

    for lead in leads {
        if lead.kind != LeadKind::Route {
            continue;
        }
        let raw = lead.value.trim();
        if raw.is_empty()
            || raw.contains('{')
            || raw.starts_with('#')
            || raw.to_ascii_lowercase().starts_with("javascript:")
            || raw.to_ascii_lowercase().starts_with("mailto:")
            || raw.to_ascii_lowercase().starts_with("tel:")
        {
            continue;
        }
        let url = if raw.starts_with("http://") || raw.starts_with("https://") {
            Url::parse(raw)
        } else {
            base.join(raw)
        };
        let Ok(mut url) = url else {
            continue;
        };
        if !matches!(url.scheme(), "http" | "https") {
            continue;
        }
        url.set_fragment(None);

        let mut origin = url.clone();
        origin.set_path("");
        origin.set_query(None);
        origin.set_fragment(None);
        let origin = origin.as_str().trim_end_matches('/').to_string();

        let asset = store.upsert_asset(
            engagement_id,
            AssetKind::Url,
            &origin,
            &serde_json::json!({"source": "recon_lead"}),
        )?;

        let method = lead
            .attrs
            .get("method")
            .and_then(|value| value.as_str())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        let mut params: Vec<Param> = url
            .query_pairs()
            .map(|(name, value)| Param {
                name: name.to_string(),
                location: ParamLocation::Query,
                sample: Some(value.to_string()),
            })
            .collect();

        let input_values = lead
            .attrs
            .get("input_values")
            .and_then(|value| value.as_object());
        if let Some(inputs) = lead.attrs.get("inputs").and_then(|value| value.as_array()) {
            for input in inputs.iter().filter_map(|value| value.as_str()) {
                let sample = input_values
                    .and_then(|values| values.get(input))
                    .and_then(|value| value.as_str())
                    .unwrap_or("test")
                    .to_string();
                params.push(Param {
                    name: input.to_string(),
                    location: if method == "GET" {
                        ParamLocation::Query
                    } else {
                        ParamLocation::Body
                    },
                    sample: Some(sample),
                });
            }
        }

        let mut seen = BTreeSet::new();
        params.retain(|param| seen.insert((param.name.clone(), format!("{:?}", param.location))));

        let path = if url.path().is_empty() {
            "/".to_string()
        } else {
            url.path().to_string()
        };
        route_methods.insert(path.clone(), method.clone());
        store.upsert_endpoint(
            engagement_id,
            asset.id,
            &method,
            &path,
            &params,
            None,
            &[],
            None,
            None,
        )?;
        created += 1;
    }

    // Merge standalone parameter leads (typically JSON body keys from inline
    // JavaScript) into the endpoints created by the route leads.
    let endpoints = store.list_endpoints(engagement_id)?;
    for lead in leads {
        if lead.kind != LeadKind::Param {
            continue;
        }
        let name = lead.value.trim();
        if name.is_empty() || name.contains(' ') {
            continue;
        }
        let Some(route) = lead.attrs.get("route").and_then(|value| value.as_str()) else {
            continue;
        };
        let resolved = if route.starts_with("http://") || route.starts_with("https://") {
            Url::parse(route)
        } else {
            base.join(route)
        };
        let Ok(resolved) = resolved else {
            continue;
        };
        let path = if resolved.path().is_empty() {
            "/".to_string()
        } else {
            resolved.path().to_string()
        };
        let location = lead
            .attrs
            .get("location")
            .and_then(|value| value.as_str())
            .unwrap_or("query");
        let method = lead
            .attrs
            .get("method")
            .and_then(|value| value.as_str())
            .map(str::to_ascii_uppercase)
            .or_else(|| route_methods.get(&path).cloned())
            .unwrap_or_else(|| {
                if matches!(location, "body" | "json") {
                    "POST".to_string()
                } else {
                    "GET".to_string()
                }
            });
        let Some(endpoint) = find_endpoint(&endpoints, &path, &method) else {
            continue;
        };
        let sample = lead
            .attrs
            .get("sample")
            .and_then(|value| value.as_str())
            .unwrap_or("test")
            .to_string();
        let mut params = endpoint.params.clone();
        match location {
            "body" | "json" => {
                params.push(Param {
                    name: name.to_string(),
                    location: ParamLocation::Body,
                    sample: Some(sample.clone()),
                });
                params.push(Param {
                    name: name.to_string(),
                    location: ParamLocation::Json,
                    sample: Some(sample),
                });
            }
            "header" => params.push(Param {
                name: name.to_string(),
                location: ParamLocation::Header,
                sample: Some(sample),
            }),
            "cookie" => params.push(Param {
                name: name.to_string(),
                location: ParamLocation::Cookie,
                sample: Some(sample),
            }),
            _ => params.push(Param {
                name: name.to_string(),
                location: ParamLocation::Query,
                sample: Some(sample),
            }),
        }
        let mut seen = BTreeSet::new();
        params.retain(|param| seen.insert((param.name.clone(), format!("{:?}", param.location))));
        store.upsert_endpoint(
            engagement_id,
            endpoint.asset_id,
            &endpoint.method,
            &endpoint.path,
            &params,
            None,
            &[],
            endpoint.status_code,
            endpoint.content_type.as_deref(),
        )?;
        created += 1;
    }

    Ok(created)
}

fn find_endpoint<'a>(endpoints: &'a [Endpoint], path: &str, method: &str) -> Option<&'a Endpoint> {
    endpoints
        .iter()
        .find(|endpoint| endpoint.path == path && endpoint.method.eq_ignore_ascii_case(method))
        .or_else(|| endpoints.iter().find(|endpoint| endpoint.path == path))
}
