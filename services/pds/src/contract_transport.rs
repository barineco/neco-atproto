use neco_atproto_xrpc::server::XrpcErrorResponse;
use necoherence::exact_json::JsonValue;
use necoherence::semantic_types::{SemanticGraph, TypeRef, TypeShape, ValueCondition};
use necoherence::semantic_validation::integer_condition;

use crate::contracts::PdsContracts;

fn invalid(message: impl Into<String>) -> XrpcErrorResponse {
    XrpcErrorResponse::new(400, Some("InvalidRequest".to_owned()), Some(message.into()))
}

fn resolved_shape<'a>(
    graph: &'a SemanticGraph,
    reference: &'a TypeRef,
) -> Result<&'a TypeShape, XrpcErrorResponse> {
    let mut reference = reference;
    for _ in 0..graph.nodes.len() {
        match graph.find_type(reference).map(|node| &node.shape) {
            Some(TypeShape::Alias { target, .. }) => reference = target,
            Some(shape) => return Ok(shape),
            None => break,
        }
    }
    Err(invalid("query type cannot be resolved"))
}

fn scalar(
    graph: &SemanticGraph,
    shape: &TypeShape,
    text: &str,
) -> Result<JsonValue, XrpcErrorResponse> {
    match shape {
        TypeShape::String(_) => Ok(JsonValue::Str(text.to_owned())),
        TypeShape::Boolean(_) => match text {
            "true" => Ok(JsonValue::Bool(true)),
            "false" => Ok(JsonValue::Bool(false)),
            _ => Err(invalid("query boolean must be true or false")),
        },
        TypeShape::Integer(spec) => {
            let binding = graph
                .profile()
                .integer_domain(spec.domain.as_deref())
                .ok_or_else(|| invalid("query integer domain cannot be resolved"))?;
            let value = if binding
                .forms
                .contains(&necoherence::semantic_types::IntegerForm::DecimalString)
            {
                JsonValue::Str(text.to_owned())
            } else {
                let digits = text
                    .strip_prefix('+')
                    .or_else(|| text.strip_prefix('-'))
                    .unwrap_or(text);
                if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    text.parse().map(JsonValue::Int).map_err(|err| {
                        invalid("query integer has invalid syntax").with_source(err)
                    })?
                } else {
                    crate::contracts::parse_exact_json_str(text).map_err(|err| {
                        invalid("query integer has invalid syntax").with_source(err)
                    })?
                }
            };
            if matches!(
                integer_condition(graph.profile(), spec, &value),
                Some(ValueCondition::WrongValueKind(_))
            ) {
                return Err(invalid("query value must be an integer"));
            }
            Ok(value)
        }
        _ => Err(invalid("query value requires a scalar type")),
    }
}

fn convert_query(
    graph: &SemanticGraph,
    params: &TypeRef,
    query: Option<&str>,
) -> Result<JsonValue, XrpcErrorResponse> {
    let shape = resolved_shape(graph, params)?;
    let mut entries: Vec<(String, JsonValue)> = Vec::new();
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (name, text) = pair.split_once('=').unwrap_or((pair, ""));
        let name = crate::http::percent_decode(name);
        let text = crate::http::percent_decode(text);
        let field = match shape {
            TypeShape::Product(product) => {
                product.fields.iter().find(|field| field.wire_name == name)
            }
            TypeShape::Unit => None,
            _ => return Err(invalid("query params require a product type")),
        };
        let field_shape = field
            .map(|field| resolved_shape(graph, &field.slot.type_ref))
            .transpose()?;
        let at_field = |mut error: XrpcErrorResponse| {
            error.message = Some(format!(
                "params $.{name}: {}",
                error.message.as_deref().unwrap_or("query value is invalid"),
            ));
            error
        };
        let (value, repeated) = match field_shape {
            Some(TypeShape::Array(array)) => (
                scalar(graph, resolved_shape(graph, &array.item.type_ref)?, &text)
                    .map_err(at_field)?,
                true,
            ),
            Some(shape) => (scalar(graph, shape, &text).map_err(at_field)?, false),
            None => {
                let value = JsonValue::Str(text);
                if let Some((_, current)) = entries.iter_mut().find(|(key, _)| key == &name) {
                    match current {
                        JsonValue::Arr(items) => items.push(value),
                        current => *current = JsonValue::Arr(vec![current.clone(), value]),
                    }
                } else {
                    entries.push((name, value));
                }
                continue;
            }
        };
        if repeated {
            if let Some((_, JsonValue::Arr(items))) =
                entries.iter_mut().find(|(key, _)| key == &name)
            {
                items.push(value);
            } else {
                entries.push((name, JsonValue::Arr(vec![value])));
            }
        } else {
            if entries.iter().any(|(key, _)| key == &name) {
                return Err(invalid(format!(
                    "query scalar {name} occurs more than once"
                )));
            }
            entries.push((name, value));
        }
    }
    Ok(JsonValue::Obj(entries))
}

pub(crate) fn query_to_json(
    contracts: &PdsContracts,
    nsid: &str,
    query: Option<&str>,
) -> Result<JsonValue, XrpcErrorResponse> {
    let operation = contracts
        .operation(nsid)
        .ok_or_else(|| invalid(format!("query operation {nsid} cannot be resolved")))?;
    let params = contracts.type_ref(&operation.params).ok_or_else(|| {
        invalid(format!(
            "query params {} cannot be resolved",
            operation.params
        ))
    })?;
    convert_query(contracts.graph(), params, query)
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_server_core::json::JsonValueExt;
    use necoherence::semantic_types::{ArraySpec, ElementContract};

    #[test]
    fn booleans_and_integers_follow_param_types() {
        let contracts = PdsContracts::embedded().unwrap();
        for (text, expected) in [("true", true), ("false", false)] {
            let value = query_to_json(
                &contracts,
                "app.bsky.feed.getAuthorFeed",
                Some(&format!(
                    "includePins={text}&limit=25&actor=did%3Aplc%3Aalice"
                )),
            )
            .unwrap();
            assert_eq!(value.get("includePins"), Some(&JsonValue::Bool(expected)));
            assert_eq!(value.get("limit"), Some(&JsonValue::Int(25.into())));
            assert_eq!(
                value.get("actor"),
                Some(&JsonValue::Str("did:plc:alice".to_owned()))
            );
        }
        let value = query_to_json(
            &contracts,
            "app.bsky.feed.getAuthorFeed",
            Some("limit=2.5e1"),
        )
        .unwrap();
        assert_eq!(value.get("limit"), Some(&JsonValue::Int(25.into())));
    }

    #[test]
    fn unknown_names_remain_strings_for_supplier_validation() {
        let contracts = PdsContracts::embedded().unwrap();
        let value = query_to_json(
            &contracts,
            "app.bsky.feed.getAuthorFeed",
            Some("unknown=false"),
        )
        .unwrap();
        assert_eq!(
            value.get("unknown"),
            Some(&JsonValue::Str("false".to_owned()))
        );
    }

    #[test]
    fn mismatched_scalars_are_invalid_requests() {
        let contracts = PdsContracts::embedded().unwrap();
        for query in [
            "includePins=FALSE",
            "includePins=1",
            "limit=hello",
            "limit=1.5",
            "limit=true",
            "limit=1&limit=2",
        ] {
            let error =
                query_to_json(&contracts, "app.bsky.feed.getAuthorFeed", Some(query)).unwrap_err();
            assert_eq!(error.status, 400);
            assert_eq!(error.error.as_deref(), Some("InvalidRequest"));
        }
    }

    #[test]
    fn defaults_and_ranges_remain_supplier_responsibilities() {
        let contracts = PdsContracts::embedded().unwrap();
        assert_eq!(
            query_to_json(&contracts, "app.bsky.feed.getAuthorFeed", None).unwrap(),
            JsonValue::Obj(vec![])
        );
        for query in ["limit=0", "limit=101", "limit=9223372036854775808"] {
            assert!(query_to_json(&contracts, "app.bsky.feed.getAuthorFeed", Some(query)).is_ok());
        }
    }

    #[test]
    fn repeated_array_values_and_aliases_preserve_order() {
        let contracts = PdsContracts::embedded().unwrap();
        let params = contracts
            .type_ref(
                &contracts
                    .operation("app.bsky.actor.getProfile")
                    .unwrap()
                    .params,
            )
            .unwrap();
        let mut graph = contracts.graph().clone();
        let TypeShape::Product(product) = resolved_shape(&graph, params).unwrap() else {
            panic!()
        };
        let field_ref = product
            .fields
            .iter()
            .find(|field| field.wire_name == "actor")
            .unwrap()
            .slot
            .type_ref
            .clone();
        let item_shape = resolved_shape(&graph, &field_ref).unwrap().clone();
        let mut item_node = graph.find_type(&field_ref).unwrap().clone();
        item_node.reference.definition_name = "query-test-item".into();
        item_node.shape = item_shape;
        let item_ref = item_node.reference.clone();
        graph.nodes.push(item_node);
        let mut array_node = graph.find_type(&field_ref).unwrap().clone();
        array_node.reference.definition_name = "query-test-array".into();
        array_node.shape = TypeShape::Array(ArraySpec {
            item: ElementContract {
                type_ref: item_ref,
                nullable: false,
            },
            min_length: None,
            max_length: None,
        });
        let array_ref = array_node.reference.clone();
        graph.nodes.push(array_node);
        graph
            .nodes
            .iter_mut()
            .find(|node| node.reference == field_ref)
            .unwrap()
            .shape = TypeShape::Alias {
            target: array_ref,
            reference_text: "query-test-array".to_owned(),
        };
        let value =
            convert_query(&graph, params, Some("actor=alice&actor=bob&actor=alice")).unwrap();
        assert_eq!(
            value.get("actor"),
            Some(&JsonValue::Arr(vec![
                JsonValue::Str("alice".to_owned()),
                JsonValue::Str("bob".to_owned()),
                JsonValue::Str("alice".to_owned()),
            ]))
        );
        assert!(
            matches!(convert_query(&graph, params, Some("actor=alice")).unwrap().get("actor"), Some(JsonValue::Arr(items)) if items.len() == 1)
        );
    }

    #[test]
    fn decimal_integer_queries_preserve_leading_zeroes_and_signs() {
        let contracts = PdsContracts::embedded().unwrap();
        for (text, expected) in [
            ("01", 1),
            ("00025", 25),
            ("%2B001", 1),
            ("-001", -1),
            ("-000", 0),
        ] {
            let value = query_to_json(
                &contracts,
                "app.bsky.feed.getAuthorFeed",
                Some(&format!("limit={text}")),
            )
            .unwrap();
            assert_eq!(value.get("limit"), Some(&JsonValue::Int(expected.into())));
        }
    }

    #[test]
    fn unknown_repeated_query_values_remain_strings_in_order() {
        let contracts = PdsContracts::embedded().unwrap();
        let value = query_to_json(
            &contracts,
            "app.bsky.feed.getAuthorFeed",
            Some("unknown=false&unknown=01&unknown=false"),
        )
        .unwrap();
        assert_eq!(
            value.get("unknown"),
            Some(&JsonValue::Arr(vec![
                JsonValue::Str("false".to_owned()),
                JsonValue::Str("01".to_owned()),
                JsonValue::Str("false".to_owned()),
            ]))
        );
    }
}
