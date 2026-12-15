use std::fmt;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dav_xml::elements::Response;
use percent_encoding::percent_decode_str;
use reqwest::blocking::Client;
use url::Url;
use zeroize::Zeroizing;

use crate::account_storage::StorageRoot;
use crate::storage_backend::{
    MetadataMode, MutationOutcome, NamespaceChange, StorageBackend, WriteBody, WriteCondition,
    read_exact_body, strong_etag, valid_logical_path, valid_path_segment, valid_remote_id,
};
use crate::{AccountError, DirectorySnapshot, Entry, FileVersion};

mod listing;

const REQUEST: &str = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/><oc:fileid/><oc:checksums/></d:prop></d:propfind>"#;
const METADATA_UNAVAILABLE: &str = "directory metadata is temporarily unavailable";

#[derive(Debug)]
pub(super) struct PropertyFailure {
    status: u16,
    properties: Vec<&'static str>,
}

impl PropertyFailure {
    pub(super) fn can_retry(&self) -> bool {
        matches!(self.status, 408 | 425 | 429 | 503)
    }

    fn account_error(status: u16, properties: Vec<&'static str>) -> AccountError {
        let mut error = AccountError::new(if status == 425 {
            METADATA_UNAVAILABLE
        } else {
            "directory property request failed"
        });
        error.dav_properties = Some(Self { status, properties });
        error
    }
}

impl fmt::Display for PropertyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DAV status {}; properties: ", self.status)?;
        if self.properties.is_empty() {
            f.write_str("none recognized")
        } else {
            f.write_str(&self.properties.join(", "))
        }
    }
}

/// Compose the storage side of an authenticated OpenCloud session. The client
/// already carries the account's HTTPS trust policy, including any custom CA.
pub(crate) fn opencloud_storage(
    base: &Url,
    token: &str,
    client: &Client,
) -> Arc<dyn StorageBackend> {
    Arc::new(OpenCloudStorage {
        base: base.clone(),
        token: Zeroizing::new(token.to_owned()),
        client: client.clone(),
    })
}

struct OpenCloudStorage {
    base: Url,
    token: Zeroizing<String>,
    client: Client,
}

impl StorageBackend for OpenCloudStorage {
    fn directory_snapshot(
        &self,
        storage: &StorageRoot,
        space: &str,
        path: &[String],
        mode: MetadataMode,
    ) -> Result<DirectorySnapshot, AccountError> {
        let (timeout, retries) = match mode {
            MetadataMode::Retry => (Duration::from_secs(15), 4),
            MetadataMode::Once => (Duration::from_secs(15), 0),
            MetadataMode::Timed(timeout) => (timeout, 0),
        };
        let observe = || {
            directory_snapshot_timed_in(
                storage,
                &self.base,
                space,
                path,
                &self.token,
                &self.client,
                timeout,
            )
        };
        for attempt in 0..retries {
            match observe() {
                Err(error) if error.message == METADATA_UNAVAILABLE => {
                    std::thread::sleep(Duration::from_millis(100 << attempt));
                }
                result => return result,
            }
        }
        observe()
    }

    fn read_range(
        &self,
        version: &FileVersion,
        range: RangeInclusive<u64>,
    ) -> Result<Vec<u8>, AccountError> {
        let (start, end) = range.into_inner();
        read_range(&self.base, version, start, end, &self.token, &self.client)
    }

    fn put_file(
        &self,
        space: &str,
        path: &[String],
        body: WriteBody,
        condition: WriteCondition<'_>,
    ) -> Result<MutationOutcome, AccountError> {
        put_file(
            &self.base,
            space,
            path,
            &self.token,
            &self.client,
            body,
            condition,
        )
    }

    fn change_namespace(
        &self,
        space: &str,
        path: &[String],
        change: NamespaceChange<'_>,
    ) -> Result<MutationOutcome, AccountError> {
        namespace_request(&self.base, space, path, &self.token, &self.client, change)
    }

    fn move_directory(
        &self,
        space: &str,
        paths: (&[String], &[String]),
        validator: &str,
        replace: bool,
    ) -> Result<MutationOutcome, AccountError> {
        move_directory(
            &self.base,
            space,
            paths,
            &self.token,
            &self.client,
            validator,
            replace,
        )
    }
}

struct Checksum(String);
impl dav_xml::Element for Checksum {
    const NAMESPACE: &'static str = "http://owncloud.org/ns";
    const PREFIX: &'static str = "oc";
    const LOCAL_NAME: &'static str = "checksum";
}
impl TryFrom<&dav_xml::Value> for Checksum {
    type Error = dav_xml::Error;
    fn try_from(value: &dav_xml::Value) -> Result<Self, Self::Error> {
        Ok(Self(value.as_str_of::<Self>()?.to_string()))
    }
}

struct Checksums(Vec<String>);
impl dav_xml::Element for Checksums {
    const NAMESPACE: &'static str = "http://owncloud.org/ns";
    const PREFIX: &'static str = "oc";
    const LOCAL_NAME: &'static str = "checksums";
}
impl TryFrom<&dav_xml::Value> for Checksums {
    type Error = dav_xml::Error;
    fn try_from(value: &dav_xml::Value) -> Result<Self, Self::Error> {
        let map = value.as_map_of::<Self>()?;
        let values = map.get_all::<Checksum>()?;
        if map.iter().count() != 1
            || values.len() > 8
            || values.iter().any(|value| {
                value.0.is_empty()
                    || value.0.len() > 256
                    || !value.0.is_ascii()
                    || value.0.chars().any(char::is_control)
            })
        {
            return Err(dav_xml::Error::InvalidValueType {
                element: "checksums",
                expected: "bounded checksum elements",
            });
        }
        Ok(Self(values.into_iter().map(|value| value.0).collect()))
    }
}

struct RawEtag(String);
impl dav_xml::Element for RawEtag {
    const NAMESPACE: &'static str = "DAV:";
    const PREFIX: &'static str = "d";
    const LOCAL_NAME: &'static str = "getetag";
}
impl TryFrom<&dav_xml::Value> for RawEtag {
    type Error = dav_xml::Error;
    fn try_from(value: &dav_xml::Value) -> Result<Self, Self::Error> {
        Ok(Self(value.as_str_of::<Self>()?.to_string()))
    }
}

struct FileId(String);
impl dav_xml::Element for FileId {
    const NAMESPACE: &'static str = "http://owncloud.org/ns";
    const PREFIX: &'static str = "oc";
    const LOCAL_NAME: &'static str = "fileid";
}
impl TryFrom<&dav_xml::Value> for FileId {
    type Error = dav_xml::Error;
    fn try_from(value: &dav_xml::Value) -> Result<Self, Self::Error> {
        Ok(Self(value.as_str_of::<Self>()?.to_string()))
    }
}

fn segments(url: &Url) -> Result<Vec<String>, AccountError> {
    let mut parts = url
        .path_segments()
        .ok_or_else(|| AccountError::new("invalid DAV href"))?
        .peekable();
    let mut nonempty = Vec::new();
    while let Some(part) = parts.next() {
        if part.is_empty() {
            if parts.peek().is_some() {
                return Err(AccountError::new("invalid DAV href segment"));
            }
        } else {
            nonempty.push(part);
        }
    }
    nonempty
        .into_iter()
        .map(|part| {
            let bytes = part.as_bytes();
            for (i, byte) in bytes.iter().enumerate() {
                if *byte == b'%'
                    && (i + 2 >= bytes.len()
                        || !bytes[i + 1].is_ascii_hexdigit()
                        || !bytes[i + 2].is_ascii_hexdigit())
                {
                    return Err(AccountError::new("invalid DAV href encoding"));
                }
            }
            let value = percent_decode_str(part)
                .decode_utf8()
                .map_err(|_| AccountError::new("DAV href is not UTF-8"))?
                .into_owned();
            if !valid_path_segment(&value) {
                return Err(AccountError::new("invalid DAV href segment"));
            }
            Ok(value)
        })
        .collect()
}

fn directory_snapshot_timed_in(
    storage: &StorageRoot,
    base: &Url,
    space: &str,
    path: &[String],
    token: &str,
    client: &Client,
    timeout: Duration,
) -> Result<DirectorySnapshot, AccountError> {
    // The opaque Space ID must also fit in a single DAV URL segment.
    if !valid_path_segment(space) || !valid_logical_path(path) {
        return Err(AccountError::new("invalid Space path"));
    }
    let mut url = base
        .join("/dav/spaces/")
        .map_err(|_| AccountError::new("invalid instance URL"))?;
    {
        let mut parts = url
            .path_segments_mut()
            .map_err(|_| AccountError::new("invalid instance URL"))?;
        parts.pop_if_empty().push(space);
        for part in path {
            parts.push(part);
        }
        parts.push("");
    }
    let wanted = segments(&url)?;
    let response = client
        .request(
            reqwest::Method::from_bytes(b"PROPFIND")
                .map_err(|_| AccountError::new("cannot prepare DAV request"))?,
            url.clone(),
        )
        .timeout(timeout)
        .bearer_auth(token)
        .header("Depth", "1")
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/xml; charset=utf-8",
        )
        .body(REQUEST)
        .send()
        .map_err(|error| AccountError::request("directory request failed", &error))?;
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(AccountError::unauthorized());
    }
    if response.status().as_u16() != 207 {
        if response.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(AccountError::directory_forbidden());
        }
        if matches!(response.status().as_u16(), 404 | 410) {
            return Err(AccountError::new("directory resource removed"));
        }
        if matches!(response.status().as_u16(), 408 | 425 | 429 | 503) {
            let mut error =
                AccountError::retryable_read("directory service temporarily unavailable");
            error.retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(crate::http::retry_after);
            return Err(error);
        }
        return Err(AccountError::new(
            "directory request did not return a DAV multistatus",
        ));
    }
    let media = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim);
    if !media.is_some_and(|v| {
        v.eq_ignore_ascii_case("application/xml") || v.eq_ignore_ascii_case("text/xml")
    }) {
        return Err(AccountError::new("directory endpoint did not return XML"));
    }
    let mut entries = DirectorySnapshot::empty_in(storage)?;
    let mut found_self = false;
    listing::responses(response, |item| {
        let Response::Propstat {
            href,
            propstat,
            error,
            location,
            ..
        } = item
        else {
            return Err(AccountError::new(
                "directory resource has no property status",
            ));
        };
        if error.is_some() || location.is_some() {
            return Err(AccountError::new("directory resource reported an error"));
        }
        let href = url
            .join(&href.to_string())
            .map_err(|_| AccountError::new("invalid DAV href"))?;
        if href.origin() != base.origin()
            || href.scheme() != "https"
            || !href.username().is_empty()
            || href.password().is_some()
            || href.query().is_some()
            || href.fragment().is_some()
        {
            return Err(AccountError::new("untrusted DAV href"));
        }
        let target = segments(&href)?;
        let is_self = target == wanted;
        if !is_self && (target.len() != wanted.len() + 1 || !target.starts_with(&wanted)) {
            return Err(AccountError::new(
                "DAV href is outside the requested directory",
            ));
        }
        let mut resource_type = None;
        let mut size = None;
        let mut modified = None;
        let mut file_id = None;
        let mut etag = None;
        let mut checksums = None;
        let mut missing_size = false;
        let mut missing_etag = false;
        let mut missing_checksums = false;
        for stat in propstat {
            if stat.status.code.as_u16() == 404
                && stat.error.is_none()
                && stat.prop.resourcetype().is_none()
                && stat.prop.getlastmodified().is_none()
                && stat.prop.get::<FileId>().is_none()
                && (stat.prop.getcontentlength().is_some()
                    || stat.prop.get::<RawEtag>().is_some()
                    || stat.prop.get::<Checksums>().is_some())
            {
                if stat.prop.getcontentlength().is_some() {
                    if missing_size || size.is_some() {
                        return Err(AccountError::new("duplicate DAV content length"));
                    }
                    missing_size = true;
                }
                if stat.prop.get::<RawEtag>().is_some() {
                    if missing_etag || etag.is_some() {
                        return Err(AccountError::new("duplicate DAV ETag"));
                    }
                    missing_etag = true;
                }
                if stat.prop.get::<Checksums>().is_some() {
                    if missing_checksums || checksums.is_some() {
                        return Err(AccountError::new("duplicate DAV checksums"));
                    }
                    missing_checksums = true;
                }
                continue;
            }
            if stat.status.code.as_u16() != 200 || stat.error.is_some() {
                #[cfg(feature = "fault-injection")]
                if std::env::var_os("CIRRUS_TEST_DAV_DIAGNOSTICS").is_some() {
                    eprintln!(
                        "cirrus lab DAV propstat: status={} error={} type={} modified={} id={} size={} etag={} checksums={}",
                        stat.status.code.as_u16(),
                        stat.error.is_some(),
                        stat.prop.resourcetype().is_some(),
                        stat.prop.getlastmodified().is_some(),
                        stat.prop.get::<FileId>().is_some(),
                        stat.prop.getcontentlength().is_some(),
                        stat.prop.get::<RawEtag>().is_some(),
                        stat.prop.get::<Checksums>().is_some()
                    );
                }
                let properties = [
                    (stat.prop.resourcetype().is_some(), "resourcetype"),
                    (stat.prop.getlastmodified().is_some(), "getlastmodified"),
                    (stat.prop.get::<FileId>().is_some(), "fileid"),
                    (stat.prop.getcontentlength().is_some(), "getcontentlength"),
                    (stat.prop.get::<RawEtag>().is_some(), "getetag"),
                    (stat.prop.get::<Checksums>().is_some(), "checksums"),
                ]
                .into_iter()
                .filter_map(|(present, name)| present.then_some(name))
                .collect();
                return Err(PropertyFailure::account_error(
                    stat.status.code.as_u16(),
                    properties,
                ));
            }
            if let Some(value) = stat.prop.resourcetype() {
                if resource_type.is_some() {
                    return Err(AccountError::new("duplicate DAV resource type"));
                }
                resource_type = Some(match value {
                    None => false,
                    Some(Ok(value)) => value.is_collection(),
                    Some(Err(_)) => return Err(AccountError::new("invalid DAV resource type")),
                });
            }
            if let Some(value) = stat.prop.getcontentlength() {
                if size.is_some() || missing_size {
                    return Err(AccountError::new("duplicate DAV content length"));
                }
                size = Some(match value {
                    Some(Ok(value)) => value.0,
                    _ => return Err(AccountError::new("invalid DAV content length")),
                });
            }
            if let Some(value) = stat.prop.getlastmodified() {
                if modified.is_some() {
                    return Err(AccountError::new("duplicate DAV modification time"));
                }
                modified = Some(match value {
                    Some(Ok(value)) => SystemTime::from(value.0),
                    _ => return Err(AccountError::new("invalid DAV modification time")),
                });
            }
            if let Some(value) = stat.prop.get::<FileId>() {
                if file_id.is_some() {
                    return Err(AccountError::new("duplicate DAV file ID"));
                }
                let id = match value {
                    Some(Ok(value)) => value.0,
                    _ => return Err(AccountError::new("invalid DAV file ID")),
                };
                if !valid_remote_id(&id) {
                    return Err(AccountError::new("invalid DAV file ID"));
                }
                file_id = Some(id);
            }
            if let Some(value) = stat.prop.get::<RawEtag>() {
                if etag.is_some() || missing_etag {
                    return Err(AccountError::new("duplicate DAV ETag"));
                }
                etag = Some(match value {
                    Some(Ok(value)) => value.0,
                    _ => return Err(AccountError::new("invalid DAV ETag")),
                });
            }
            if let Some(value) = stat.prop.get::<Checksums>() {
                if checksums.is_some() || missing_checksums {
                    return Err(AccountError::new("duplicate DAV checksums"));
                }
                checksums = Some(match value {
                    None => Vec::new(),
                    Some(Ok(value)) => value.0,
                    Some(Err(_)) => return Err(AccountError::new("invalid DAV checksums")),
                });
            }
        }
        let directory =
            resource_type.ok_or_else(|| AccountError::new("DAV resource type is missing"))?;
        let modified =
            modified.ok_or_else(|| AccountError::new("DAV modification time is missing"))?;
        let file_id = file_id.ok_or_else(|| AccountError::new("DAV file ID is missing"))?;
        if is_self {
            if found_self || !directory {
                return Err(AccountError::new("invalid DAV directory response"));
            }
            found_self = true;
            let etag = etag
                .filter(|value| strong_etag(value))
                .ok_or_else(|| AccountError::new("directory self strong ETag unavailable"))?;
            entries.set_remote_parent(&file_id, &etag)?;
        } else {
            if !directory && size.is_none() {
                return Err(AccountError::new("DAV file size is missing"));
            }
            let name = target
                .last()
                .ok_or_else(|| AccountError::new("invalid DAV child"))?
                .clone();
            let entry = Entry {
                name,
                directory,
                size: if directory { None } else { size },
                modified,
                id: file_id,
                etag: etag.filter(|value| strong_etag(value)),
                checksums: checksums.unwrap_or_default(),
            };
            entries.insert(&entry)?;
        }
        Ok(())
    })?;
    if !found_self {
        return Err(AccountError::new("DAV directory response is incomplete"));
    }
    #[cfg(feature = "fault-injection")]
    crate::wait_test_window("CIRRUS_TEST_NAMESPACE_SCRATCH_WINDOW")?;
    Ok(entries)
}

fn read_range(
    base: &Url,
    version: &FileVersion,
    start: u64,
    end: u64,
    token: &str,
    client: &Client,
) -> Result<Vec<u8>, AccountError> {
    let mut url = base
        .join("/dav/spaces/")
        .map_err(|_| AccountError::new("invalid instance URL"))?;
    {
        let mut parts = url
            .path_segments_mut()
            .map_err(|_| AccountError::new("invalid instance URL"))?;
        parts.pop_if_empty().push(&version.space);
        for part in &version.path {
            parts.push(part);
        }
    }
    let response = client
        .get(url)
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT_ENCODING, "identity")
        .header(reqwest::header::RANGE, format!("bytes={start}-{end}"))
        .header(reqwest::header::IF_MATCH, &version.etag)
        .header(reqwest::header::IF_RANGE, &version.etag)
        .send()
        .map_err(|error| AccountError::request("range request failed", &error))?;
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Err(AccountError::unauthorized());
    }
    let headers = response.headers();
    if matches!(response.status().as_u16(), 408 | 425 | 429 | 503) {
        return Err(AccountError::retryable_read(
            "range service temporarily unavailable",
        ));
    }
    let expected_range = format!("bytes {start}-{end}/{}", version.size);
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT
        || headers.get_all(reqwest::header::ETAG).iter().count() != 1
        || headers
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            != Some(version.etag.as_str())
        || headers
            .get_all(reqwest::header::CONTENT_RANGE)
            .iter()
            .count()
            != 1
        || headers
            .get(reqwest::header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            != Some(expected_range.as_str())
        || headers
            .get_all(reqwest::header::CONTENT_ENCODING)
            .iter()
            .count()
            > 1
        || headers
            .get(reqwest::header::CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(AccountError::new("invalid range response"));
    }
    let invalid_length = || AccountError::new("invalid range response length");
    let length = end
        .checked_sub(start)
        .and_then(|span| span.checked_add(1))
        .ok_or_else(invalid_length)?;
    read_exact_body(response, length)
        .map_err(|_| AccountError::retryable_read("cannot read range response"))?
        .ok_or_else(invalid_length)
}

fn mutation_target(base: &Url, space: &str, path: &[String]) -> Result<Url, AccountError> {
    if !valid_path_segment(space) || path.is_empty() || !valid_logical_path(path) {
        return Err(AccountError::new("invalid Space path"));
    }
    let mut url = base
        .join("/dav/spaces/")
        .map_err(|_| AccountError::new("invalid instance URL"))?;
    {
        let mut parts = url
            .path_segments_mut()
            .map_err(|_| AccountError::new("invalid instance URL"))?;
        parts.pop_if_empty().push(space);
        for part in path {
            parts.push(part);
        }
    }
    Ok(url)
}

fn mutation_outcome(status: reqwest::StatusCode) -> MutationOutcome {
    // Non-acknowledging responses must not trigger token refresh or a replay.
    match status.as_u16() {
        code @ (200 | 201 | 204) => MutationOutcome::Acknowledged(code),
        409 | 412 => MutationOutcome::PreconditionRejected,
        401 | 408 | 429 => MutationOutcome::Unconfirmed,
        400..=499 => MutationOutcome::Rejected,
        _ => MutationOutcome::Unconfirmed,
    }
}

fn put_file(
    base: &Url,
    space: &str,
    path: &[String],
    token: &str,
    client: &Client,
    body: WriteBody,
    condition: WriteCondition<'_>,
) -> Result<MutationOutcome, AccountError> {
    let url = mutation_target(base, space, path)?;
    let mut request = client
        .put(url)
        .bearer_auth(token)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
    request = match condition {
        WriteCondition::Create => request.header(reqwest::header::IF_NONE_MATCH, "*"),
        WriteCondition::Replace(etag) => request.header(reqwest::header::IF_MATCH, etag),
    };
    request
        .body(reqwest::blocking::Body::sized(body.reader, body.length))
        .send()
        .map(|response| mutation_outcome(response.status()))
        .map_err(|error| AccountError::uncertain_upload(&error))
}

fn namespace_request(
    base: &Url,
    space: &str,
    path: &[String],
    token: &str,
    client: &Client,
    change: NamespaceChange<'_>,
) -> Result<MutationOutcome, AccountError> {
    let url = mutation_target(base, space, path)?;
    let request = match change {
        NamespaceChange::CreateDirectory => client
            .request(
                reqwest::Method::from_bytes(b"MKCOL")
                    .map_err(|_| AccountError::new("cannot prepare DAV request"))?,
                url,
            )
            .header(reqwest::header::IF_NONE_MATCH, "*"),
        NamespaceChange::Delete(etag) => client.delete(url).header(reqwest::header::IF_MATCH, etag),
    };
    request
        .bearer_auth(token)
        .send()
        .map(|response| mutation_outcome(response.status()))
        .map_err(|error| AccountError::request("namespace operation outcome is uncertain", &error))
}

fn move_directory(
    base: &Url,
    space: &str,
    paths: (&[String], &[String]),
    token: &str,
    client: &Client,
    etag: &str,
    replace: bool,
) -> Result<MutationOutcome, AccountError> {
    let source = mutation_target(base, space, paths.0)?;
    let destination = mutation_target(base, space, paths.1)?;
    let method = reqwest::Method::from_bytes(b"MOVE")
        .map_err(|_| AccountError::new("cannot prepare DAV request"))?;
    client
        .request(method, source)
        .bearer_auth(token)
        .header("Destination", destination.as_str())
        .header("Overwrite", if replace { "T" } else { "F" })
        .header(reqwest::header::IF_MATCH, etag)
        .send()
        .map(|response| mutation_outcome(response.status()))
        .map_err(|error| AccountError::request("directory move outcome is uncertain", &error))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Cursor, Read, Write};
    use std::net::TcpListener;

    use super::{
        Client, Duration, MutationOutcome, Url, WriteBody, WriteCondition, mutation_target,
        opencloud_storage,
    };

    #[test]
    fn mutation_target_encodes_segments_and_rejects_invalid_depth() {
        let base = Url::parse("https://example.invalid:8443/ignored/base?query#fragment").unwrap();
        let path = ["deep dir".to_owned(), "雪%2F".to_owned()];
        assert_eq!(
            mutation_target(&base, "space id", &path).unwrap().as_str(),
            "https://example.invalid:8443/dav/spaces/space%20id/deep%20dir/%E9%9B%AA%252F"
        );

        let too_deep = vec!["dir".to_owned(); 129];
        for path in [&[][..], too_deep.as_slice()] {
            let error = mutation_target(&base, "space id", path).unwrap_err();
            assert_eq!(
                error.message,
                "invalid Space path",
                "path depth: {}",
                path.len()
            );
        }
    }

    #[test]
    fn conditional_put_streams_exact_body_and_reports_precondition_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let payload = b"staged bytes";
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert_ne!(
                    reader.read_line(&mut headers).unwrap(),
                    0,
                    "missing PUT headers"
                );
            }
            assert!(headers.starts_with("PUT /dav/spaces/space/target%20file HTTP/1.1\r\n"));
            let headers = headers.to_ascii_lowercase();
            assert!(headers.contains("\r\nif-match: \"original\"\r\n"));
            assert!(!headers.contains("\r\nif-none-match:"));
            assert!(headers.contains("\r\nauthorization: bearer disposable-token\r\n"));
            assert!(headers.contains(&format!("\r\ncontent-length: {}\r\n", payload.len())));
            let mut received = [0; 12];
            reader.read_exact(&mut received).unwrap();
            assert_eq!(&received, payload);
            socket
                .write_all(b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let backend = opencloud_storage(&base, "disposable-token", &client);
        let body = WriteBody::new(Cursor::new(payload), payload.len() as u64);
        let outcome = backend.put_file(
            "space",
            &["target file".into()],
            body,
            WriteCondition::Replace("\"original\""),
        );
        assert!(matches!(
            outcome.unwrap(),
            MutationOutcome::PreconditionRejected
        ));
        server.join().unwrap();
    }
}
