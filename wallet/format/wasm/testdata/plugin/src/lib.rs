use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    name: String,
    proof: String,
    status: Option<String>,
}

#[no_mangle]
pub extern "C" fn abi_version() -> u64 {
    let version = b"1.0.0";
    ((version.as_ptr() as u64) << 32) | (version.len() as u64)
}

#[no_mangle]
pub extern "C" fn alloc(len: u32) -> u32 {
    Box::into_raw(vec![0u8; len as usize].into_boxed_slice()) as *mut u8 as u32
}

#[no_mangle]
pub unsafe extern "C" fn free(ptr: u32, len: u32) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
        ptr as *mut u8,
        len as usize,
    )));
}

fn document(ptr: u32, len: u32) -> Option<Value> {
    let bytes = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    serde_json::from_slice(bytes).ok()
}

fn output(value: Value) -> u64 {
    let bytes = serde_json::to_vec(&value).unwrap().into_boxed_slice();
    let len = bytes.len() as u64;
    ((Box::into_raw(bytes) as *mut u8 as u64) << 32) | len
}

fn credential(value: &Value) -> Option<(Vec<u8>, Credential)> {
    let raw = STANDARD.decode(value.as_str()?).ok()?;
    let parsed: Credential = serde_json::from_slice(&raw).ok()?;
    if parsed.name.is_empty()
        || parsed.name.contains('\0')
        || STANDARD.decode(&parsed.proof).ok()?.len() != 64
    {
        return None;
    }
    Some((raw, parsed))
}

#[no_mangle]
pub extern "C" fn parse(ptr: u32, len: u32) -> u64 {
    let Some(request) = document(ptr, len) else {
        return 0;
    };
    let Some((_, parsed)) = credential(&request["value"]) else {
        return 0;
    };
    let mut fields = json!({"format":request["format"], "claimed_issuer":"did:example:issuer",
        "types":["ExampleCredential"], "meta":{"type_values":[["ExampleCredential"]]},
        "claims":{"name":parsed.name}, "disclosure":{"selectable":false},
        "key_locators":[{"key_id":"did:example:issuer#key"}]});
    if let Some(status) = parsed.status {
        let Ok(status) = serde_json::from_str::<Value>(&status) else {
            return 0;
        };
        fields["status"] = status;
    }
    output(fields)
}

#[no_mangle]
pub extern "C" fn verify(ptr: u32, len: u32) -> u64 {
    let Some(request) = document(ptr, len) else {
        return 0;
    };
    let value = &request["value"];
    let Some(now) = value["now"].as_str() else {
        return 0;
    };
    if value["clock_skew_ns"].as_i64().is_none_or(|skew| skew < 0) {
        return 0;
    }
    let Some((raw, parsed)) = credential(&value["raw"]) else {
        return 0;
    };
    let Ok(signature) = STANDARD.decode(&parsed.proof) else {
        return 0;
    };
    let Ok(signature) = Signature::from_slice(&signature) else {
        return 0;
    };
    let Some(keys) = value["keys"].as_array().filter(|keys| keys.len() == 1) else {
        return 0;
    };
    let Some(candidates) = keys[0]["candidates"].as_array() else {
        return 0;
    };
    let message = match parsed.status {
        Some(status) => format!("{}\0{status}", parsed.name),
        None => parsed.name,
    };
    for (candidate, jwk) in candidates.iter().enumerate() {
        if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
            continue;
        }
        let Some(x) = jwk["x"].as_str() else {
            continue;
        };
        let Ok(bytes) = URL_SAFE_NO_PAD.decode(x) else {
            continue;
        };
        let Ok(bytes) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            continue;
        };
        let Ok(key) = VerifyingKey::from_bytes(&bytes) else {
            continue;
        };
        if key.verify_strict(message.as_bytes(), &signature).is_err() {
            continue;
        }
        return output(
            json!({"candidates":[candidate], "algorithm":"EdDSA", "at":now,
            "raw_digest":URL_SAFE_NO_PAD.encode(Sha256::digest(&raw))}),
        );
    }
    0
}

#[no_mangle]
pub extern "C" fn create_presentation_signing_input(ptr: u32, len: u32) -> u64 {
    let Some(request) = document(ptr, len) else {
        return 0;
    };
    let value = &request["value"];
    let Some((_, parsed)) = credential(&value["raw"]) else {
        return 0;
    };
    let bound = !value["holder"].is_null();
    let token = json!({"name":parsed.name, "aud":value["audience"], "nonce":value["nonce"]});
    let message = STANDARD.encode(serde_json::to_vec(&token).unwrap());
    let mut signing =
        json!({"state":{"token":token, "disclosed":[["name"]], "bound":bound}, "message":message});
    if bound {
        signing["algorithm"] = value["holder"]["algorithm"].clone();
    }
    output(signing)
}

#[no_mangle]
pub extern "C" fn finish_presentation(ptr: u32, len: u32) -> u64 {
    let Some(request) = document(ptr, len) else {
        return 0;
    };
    let value = &request["value"];
    let state = &value["state"];
    let mut token = state["token"].clone();
    if state["bound"] == true {
        token["signature"] = value["signature"].clone();
    }
    output(json!({"token":token, "disclosed":state["disclosed"], "key_bound":state["bound"]}))
}
