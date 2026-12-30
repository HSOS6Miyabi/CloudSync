use super::backend::*;
use super::stream::{DestinationChanged, Pipe, Publication};
use crate::remote_store::Stat;
use futures_util::StreamExt;
use s3s::{
    dto::*, S3Error as Error, S3ErrorCode::*, S3Request as Req, S3Response as Res, S3Result as R,
    S3,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};
pub(super) struct BucketStore {
    db: Backend,
    bucket: String,
    tags: Tags,
}
fn internal<T>(_: T) -> Error {
    Error::new(InternalError)
}
fn publication_error(err: anyhow::Error) -> Error {
    if err.is::<DestinationChanged>() {
        Error::new(PreconditionFailed)
    } else {
        internal(err)
    }
}
// Preserve multipart validators while the same backend revision is visible.
#[derive(Clone, Default)]
struct Tags(Arc<std::sync::Mutex<HashMap<String, (Stat, ETag)>>>);
impl Tags {
    fn forget(&self, p: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(p);
    }
    fn remember(&self, p: String, st: Stat, etag: ETag) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 8192 {
            map.clear()
        }
        map.insert(p, (st, etag));
    }
    fn get(&self, p: &str, st: &Stat) -> ETag {
        if let Some((rev, t)) = self.0.lock().unwrap_or_else(|e| e.into_inner()).get(p) {
            if rev == st {
                return t.clone();
            }
        }
        ETag::Strong(
            blake3::hash(format!("{p}:{st:?}").as_bytes())
                .to_hex()
                .to_string(),
        )
    }
}
impl BucketStore {
    pub fn new(db: Backend, bucket: String) -> Self {
        Self {
            db,
            bucket,
            tags: Tags::default(),
        }
    }
    fn check(&self, b: &str) -> R {
        if b != self.bucket {
            return Err(Error::new(NoSuchBucket));
        }
        Ok(())
    }
    fn path(&self, b: &str, k: &str) -> R<String> {
        self.check(b)?;
        if k.is_empty() {
            return Err(Error::new(InvalidArgument));
        }
        self.db.path(k).map_err(|_| Error::new(InvalidArgument))
    }
    async fn publication(&self, p: &str, yes: Option<IfMatch>, no: Option<IfNoneMatch>) -> R<Publication> {
        if yes.is_none() && no.is_none() {
            return Ok(Publication::Replace);
        }
        let rule = if yes.is_none() && no.as_ref().is_some_and(|c| c.is_any()) {
            Publication::Create
        } else {
            let tags = self.tags.clone();
            let path = p.to_owned();
            Publication::Conditional(Arc::new(move |st| conditions(&tags, &path, st, yes.clone(), no.clone())))
        };
        let preflight = rule.clone();
        let path = p.to_owned();
        let pp = self.db.pp().clone();
        self.db
            .call(move |s| preflight.check_with_preprocess(s, &path, &pp))
            .await
            .map_err(publication_error)?;
        Ok(rule)
    }
    async fn file(&self, b: &str, k: &str) -> R<(String, Stat)> {
        let p = self.path(b, k)?;
        let name = p.clone();
        let pp = self.db.pp().clone();
        let st = self
            .db
            .call(move |s| pp.stat_logical(s, &name))
            .await
            .map_err(internal)?
            .filter(|v| v.file)
            .ok_or_else(|| Error::new(NoSuchKey))?;
        Ok((p, st))
    }
}
#[async_trait::async_trait]
impl S3 for BucketStore {
    async fn list_buckets(&self, _: Req<ListBucketsInput>) -> R<Res<ListBucketsOutput>> {
        Ok(Res::new(ListBucketsOutput {
            buckets: Some(vec![Bucket {
                name: Some(self.bucket.clone()),
                ..Default::default()
            }]),
            ..Default::default()
        }))
    }
    async fn head_bucket(&self, r: Req<HeadBucketInput>) -> R<Res<HeadBucketOutput>> {
        self.check(&r.input.bucket)?;
        Ok(Res::new(Default::default()))
    }
    async fn get_bucket_location(
        &self,
        r: Req<GetBucketLocationInput>,
    ) -> R<Res<GetBucketLocationOutput>> {
        self.check(&r.input.bucket)?;
        Ok(Res::new(Default::default()))
    }
    async fn head_object(&self, r: Req<HeadObjectInput>) -> R<Res<HeadObjectOutput>> {
        let i = r.input;
        let (p, st) = self.file(&i.bucket, &i.key).await?;
        if !conditions(&self.tags, &p, Some(&st), i.if_match, None) {
            return Err(Error::new(PreconditionFailed));
        }
        if !conditions(&self.tags, &p, Some(&st), None, i.if_none_match) {
            return Err(Error::new(NotModified));
        }
        Ok(Res::new(HeadObjectOutput {
            content_length: Some(st.size as i64),
            accept_ranges: Some("bytes".into()),
            last_modified: Some(time(&st).into()),
            e_tag: Some(self.tags.get(&p, &st)),
            ..Default::default()
        }))
    }
    async fn get_object(&self, r: Req<GetObjectInput>) -> R<Res<GetObjectOutput>> {
        let i = r.input;
        let (p, st) = self.file(&i.bucket, &i.key).await?;
        if !conditions(&self.tags, &p, Some(&st), i.if_match, None) {
            return Err(Error::new(PreconditionFailed));
        }
        if !conditions(&self.tags, &p, Some(&st), None, i.if_none_match) {
            return Err(Error::new(NotModified));
        }
        let range = i
            .range
            .as_ref()
            .map(|v| v.check(st.size))
            .transpose()
            .map_err(|_| Error::new(InvalidRange))?
            .unwrap_or(0..st.size);
        let end = range.end;
        let len = end - range.start;
        let content_range = i.range.map(|_| {
            format!(
                "bytes {}-{}/{}",
                range.start,
                end.saturating_sub(1),
                st.size
            )
        });
        let etag = self.tags.get(&p, &st);
        let body = if !self.db.pp().is_transformed_path(&p)
            && matches!(self.db.0.as_ref(), crate::remote_store::Store::Local(_))
        {
            let crate::remote_store::Store::Local(root) = self.db.0.as_ref() else {
                unreachable!()
            };
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            // Read every chunk of a range from the same file, even if the
            // published pathname is replaced during the response.
            let root = root.clone();
            let file = tokio::task::spawn_blocking(move || {
                let path = crate::remote_store::local_path(&root, &p)?;
                Ok::<_, anyhow::Error>(std::fs::File::open(path)?)
            }).await.map_err(internal)?.map_err(internal)?;
            let mut file = tokio::fs::File::from_std(file);
            if range.start != 0 {
                file.seek(std::io::SeekFrom::Start(range.start)).await.map_err(internal)?;
            }
            StreamingBlob::wrap(tokio_util::io::ReaderStream::with_capacity(file.take(len), 512 << 10))
        } else {
            StreamingBlob::wrap(futures_util::stream::try_unfold(
                (self.db.clone(), p, range.start),
                move |(db, p, pos)| async move {
                    if pos >= end {
                        return Ok::<_, std::io::Error>(None);
                    }
                    let n = (end - pos).min(512 << 10);
                    let data = db.read(p.clone(), pos, n).await.map_err(std::io::Error::other)?;
                    Ok(Some((data, (db, p, pos + n))))
                },
            ))
        };
        let status = if content_range.is_some() {
            axum::http::StatusCode::PARTIAL_CONTENT
        } else {
            axum::http::StatusCode::OK
        };
        Ok(Res::with_status(
            GetObjectOutput {
                body: Some(body),
                content_length: Some(len as i64),
                content_range,
                accept_ranges: Some("bytes".into()),
                last_modified: Some(time(&st).into()),
                e_tag: Some(etag),
                ..Default::default()
            },
            status,
        ))
    }

    async fn list_objects_v2(&self, r: Req<ListObjectsV2Input>) -> R<Res<ListObjectsV2Output>> {
        let i = r.input;
        self.check(&i.bucket)?;
        let prefix = i.prefix.clone().unwrap_or_default();
        let delimiter = i.delimiter.clone().unwrap_or_default();
        let start = i
            .continuation_token
            .clone()
            .or(i.start_after.clone())
            .unwrap_or_default();
        let max = i.max_keys.unwrap_or(1000).clamp(0, 1000) as usize;
        let root = self.db.1.clone();
        let tags = self.tags.clone();
        let pp = self.db.pp().clone();
        let mut items = self
            .db
            .call(move |s| {
                let mut items = BTreeMap::new();
                if max == 0 {
                    return Ok(items);
                }
                let mut todo = vec![root.clone()];
                while let Some(p) = todo.pop() {
                    for (k, st) in pp.list_logical(s, &p)? {
                        let mut name = if root.is_empty() {
                            k.clone()
                        } else {
                            let Some(rest) = k
                                .strip_prefix(&root)
                                .and_then(|s| s.strip_prefix('/'))
                            else {
                                continue;
                            };
                            rest.to_owned()
                        };
                        if !st.file {
                            name.push('/')
                        }
                        if !st.file && prefix.starts_with(&name) {
                            todo.push(k);
                            continue;
                        }
                        let Some(rest) = name.strip_prefix(&prefix) else {
                            continue;
                        };
                        let item = if let Some(pos) =
                            rest.find(&delimiter).filter(|_| !delimiter.is_empty())
                        {
                            name.truncate(prefix.len() + pos + delimiter.len());
                            None
                        } else if !st.file {
                            todo.push(k);
                            continue;
                        } else {
                            Some(Object {
                                key: Some(name.clone()),
                                size: Some(st.size as i64),
                                e_tag: Some(tags.get(&k, &st)),
                                last_modified: Some(time(&st).into()),
                                ..Default::default()
                            })
                        };
                        if name > start {
                            items.insert(name, item);
                            if items.len() > max + 1 {
                                items.pop_last();
                            }
                        }
                    }
                }
                Ok(items)
            })
            .await
            .map_err(internal)?;
        let truncated = items.len() > max && max > 0;
        if items.len() > max {
            items.pop_last();
        }
        let next = if truncated {
            items.last_key_value().map(|(k, _)| k.clone())
        } else {
            None
        };
        let count = items.len();
        let mut dirs = vec![];
        let mut objects = vec![];
        for (k, item) in items {
            if let Some(obj) = item {
                objects.push(obj)
            } else {
                dirs.push(CommonPrefix { prefix: Some(k) })
            }
        }
        Ok(Res::new(ListObjectsV2Output {
            name: Some(i.bucket),
            prefix: i.prefix,
            delimiter: i.delimiter,
            continuation_token: i.continuation_token,
            start_after: i.start_after,
            max_keys: Some(max as i32),
            key_count: Some(count as i32),
            contents: Some(objects),
            common_prefixes: Some(dirs),
            is_truncated: Some(truncated),
            next_continuation_token: next,
            ..Default::default()
        }))
    }
    async fn list_objects(&self, r: Req<ListObjectsInput>) -> R<Res<ListObjectsOutput>> {
        let out = self
            .list_objects_v2(r.map_input(|i| ListObjectsV2Input {
                bucket: i.bucket,
                prefix: i.prefix,
                delimiter: i.delimiter,
                start_after: i.marker,
                max_keys: i.max_keys,
                ..Default::default()
            }))
            .await?;
        Ok(out.map_output(|o| ListObjectsOutput {
            name: o.name,
            prefix: o.prefix,
            delimiter: o.delimiter,
            marker: o.start_after,
            max_keys: o.max_keys,
            is_truncated: o.is_truncated,
            next_marker: o.next_continuation_token,
            contents: o.contents,
            common_prefixes: o.common_prefixes,
            ..Default::default()
        }))
    }
    async fn put_object(&self, r: Req<PutObjectInput>) -> R<Res<PutObjectOutput>> {
        let i = r.input;
        let dir = i.key.ends_with('/');
        let p = self.path(&i.bucket, i.key.strip_suffix('/').unwrap_or(&i.key))?;

        let expected = i
            .content_length
            .map(|n| u64::try_from(n).map_err(|_| Error::new(InvalidArgument)))
            .transpose()?;
        let rule = self.publication(&p, i.if_match, i.if_none_match).await?;
        let mut pipe = (!dir).then(|| {
            Pipe::start(self.db.clone(), p.clone(), expected, rule.clone()).with_md5()
        });
        if let Some(mut stream) = i.body {
            while let Some(chunk) = stream.next().await {
                let data = chunk.map_err(|_| Error::new(IncompleteBody))?;
                if let Some(writer) = pipe.as_mut() {
                    writer.push(&data).await.map_err(internal)?
                } else if !data.is_empty() {
                    return Err(Error::new(InvalidArgument));
                }
            }
        }
        let etag = if let Some(writer) = pipe {
            let (rev, hash) = writer
                .finish(i.content_md5.as_deref())
                .await
                .map_err(publication_error)?;
            let tag = ETag::Strong(hash);
            self.tags.remember(p, rev, tag.clone());
            Some(tag)
        } else {
            let pp = self.db.pp().clone();
            self.db
                .write(move |s| {
                    rule.check_with_preprocess(s, &p, &pp)?;
                    pp.mkdir_logical(s, &p)
                })
                .await
                .map_err(publication_error)?;
            None
        };
        Ok(Res::new(PutObjectOutput {
            e_tag: etag,
            ..Default::default()
        }))
    }
    async fn copy_object(&self, r: Req<CopyObjectInput>) -> R<Res<CopyObjectOutput>> {
        let i = r.input;
        let dest = self.path(&i.bucket, &i.key)?;
        let CopySource::Bucket {
            bucket,
            key,
            version_id: None,
        } = i.copy_source
        else {
            return Err(Error::new(InvalidArgument));
        };
        let src = self.path(&bucket, &key)?;
        let tags = self.tags.clone();
        let pp = self.db.pp().clone();
        let result = self
            .db
            .write(move |s| {
                let Some(rev) = pp.stat_logical(s, &src)?.filter(|v| v.file) else {
                    return Ok(Err(Error::new(NoSuchKey)));
                };
                if !conditions(&tags, &src, Some(&rev), i.copy_source_if_match, i.copy_source_if_none_match) {
                    return Ok(Err(Error::new(PreconditionFailed)));
                }
                transfer_logical(s, &pp, &src, &dest, false)?;
                let st = pp
                    .stat_logical(s, &dest)?
                    .ok_or_else(|| anyhow::anyhow!("missing target"))?;
                Ok(Ok(CopyObjectResult {
                    e_tag: Some(tags.get(&dest, &st)),
                    last_modified: Some(time(&st).into()),
                    ..Default::default()
                }))
            })
            .await
            .map_err(internal)??;
        Ok(Res::new(CopyObjectOutput {
            copy_object_result: Some(result),
            ..Default::default()
        }))
    }
    async fn delete_object(&self, r: Req<DeleteObjectInput>) -> R<Res<DeleteObjectOutput>> {
        let i = r.input;
        if i.version_id.is_some()
            || i.if_match_last_modified_time.is_some()
            || i.if_match_size.is_some()
        {
            return Err(Error::new(NotImplemented));
        }
        let dir = i.key.ends_with('/');
        let p = self.path(&i.bucket, i.key.strip_suffix('/').unwrap_or(&i.key))?;
        let tags = self.tags.clone();
        let forget_key = p.clone();
        let pp = self.db.pp().clone();
        let ok = self
            .db
            .write(move |s| {
                let st = pp.stat_logical(s, &p)?;
                if !conditions(&tags, &p, st.as_ref(), i.if_match, None) {
                    return Ok(false);
                }
                if let Some(st) = st {
                    if dir && !st.file {
                        pp.remove_dir_logical(s, &p)?
                    } else if !dir && st.file {
                        pp.delete_logical(s, &p)?
                    }
                }
                Ok(true)
            })
            .await
            .map_err(internal)?;
        if !ok {
            return Err(Error::new(PreconditionFailed));
        }
        self.tags.forget(&forget_key);
        Ok(Res::new(Default::default()))
    }
    async fn delete_objects(&self, r: Req<DeleteObjectsInput>) -> R<Res<DeleteObjectsOutput>> {
        let i = r.input;
        self.check(&i.bucket)?;
        if i.delete.objects.len() > 1000 {
            return Err(Error::new(InvalidArgument));
        }
        let mut deleted = Vec::new();
        let mut errors = Vec::new();
        for item in i.delete.objects {
            let key = item.key;
            let dir = key.ends_with('/');
            let path = self.path(&i.bucket, key.strip_suffix('/').unwrap_or(&key));
            let forget_key = path.as_ref().ok().cloned();
            let success = match path {
                Ok(p)
                    if item.version_id.is_none()
                        && item.last_modified_time.is_none()
                        && item.size.is_none()
                        && item.e_tag.is_none() =>
                {
                    let pp = self.db.pp().clone();
                    self.db
                        .write(move |s| {
                            if let Some(st) = pp.stat_logical(s, &p)? {
                                if dir && !st.file {
                                    pp.remove_dir_logical(s, &p)?
                                } else if !dir && st.file {
                                    pp.delete_logical(s, &p)?
                                }
                            }
                            Ok(())
                        })
                        .await
                        .is_ok()
                }
                _ => false,
            };
            if !success {
                errors.push(s3s::dto::Error {
                    key: Some(key),
                    code: Some("AccessDenied".into()),
                    ..Default::default()
                })
            } else {
                if let Some(k) = forget_key {
                    self.tags.forget(&k);
                }
                if !i.delete.quiet.unwrap_or(false) {
                    deleted.push(DeletedObject {
                        key: Some(key),
                        ..Default::default()
                    })
                }
            }
        }
        Ok(Res::new(DeleteObjectsOutput {
            deleted: Some(deleted),
            errors: Some(errors),
            ..Default::default()
        }))
    }
    async fn upload_part_copy(&self, r: Req<UploadPartCopyInput>) -> R<Res<UploadPartCopyOutput>> {
        let i = &r.input;
        self.path(&i.bucket, &i.key)?;
        if !(1..=10000).contains(&i.part_number) {
            return Err(Error::new(InvalidPart));
        }
        let (id, dest, n) = (i.upload_id.clone(), i.key.clone(), i.part_number);
        let j = &self.db.3.parts;
        let _guard = j.gate(&id).read().await;
        let upload = j.get(&id, &dest).map_err(|_| Error::new(NoSuchUpload))?;
        let CopySource::Bucket {
            bucket,
            key,
            version_id: None,
        } = &i.copy_source
        else {
            return Err(Error::new(InvalidArgument));
        };
        let range = i
            .copy_source_range
            .as_deref()
            .map(Range::parse)
            .transpose()
            .map_err(|_| Error::new(InvalidRange))?;
        if let (Some(native), Some(up)) = (&self.db.3.native, &upload.remote) {
            let dest_full = self.path(&i.bucket, &dest)?;
            let src_full = self.path(bucket, key)?;
            if !self.db.pp().is_transformed_path(&src_full)
                && !self.db.pp().is_transformed_path(&dest_full)
            {
                let (src, st) = self.file(bucket, key).await?;
                if !conditions(
                    &self.tags,
                    &src,
                    Some(&st),
                    i.copy_source_if_match.clone(),
                    i.copy_source_if_none_match.clone(),
                ) {
                    return Err(Error::new(PreconditionFailed));
                }
                let len = range
                    .as_ref()
                    .map(|r| r.check(st.size))
                    .transpose()
                    .map_err(|_| Error::new(InvalidRange))?
                    .map_or(st.size, |v| v.end - v.start);
                let tag = native
                    .copy_part(
                        &dest_full,
                        up,
                        n,
                        &src,
                        i.copy_source_range.as_deref(),
                        None,
                    )
                    .await
                    .map_err(internal)?;
                j.receipt(&upload, n, &tag, len).map_err(internal)?;
                return Ok(Res::new(UploadPartCopyOutput {
                    copy_part_result: Some(CopyPartResult {
                        e_tag: Some(ETag::Strong(tag)),
                        last_modified: Some(std::time::SystemTime::now().into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }));
            }
        }
        let input = GetObjectInput {
            bucket: bucket.to_string(),
            key: key.to_string(),
            range,
            if_match: i.copy_source_if_match.clone(),
            if_none_match: i.copy_source_if_none_match.clone(),
            ..Default::default()
        };
        let source = self.get_object(r.map_input(|_| input)).await?.output;

        let etag = ETag::Strong(
            self.db
                .part(
                    &upload,
                    n,
                    source.body,
                    source.content_length.map(|n| n as u64),
                    None,
                )
                .await
                .map_err(internal)?,
        );
        Ok(Res::new(UploadPartCopyOutput {
            copy_part_result: Some(CopyPartResult {
                e_tag: Some(etag),
                last_modified: Some(std::time::SystemTime::now().into()),
                ..Default::default()
            }),
            ..Default::default()
        }))
    }
    async fn list_multipart_uploads(
        &self,
        r: Req<ListMultipartUploadsInput>,
    ) -> R<Res<ListMultipartUploadsOutput>> {
        let i = r.input;
        self.check(&i.bucket)?;
        if i.delimiter.is_some() {
            return Err(Error::new(NotImplemented));
        }
        let map = self
            .db
            .3
            .parts
            .sessions(false)
            .map_err(internal)?
            .into_iter()
            .map(|u| (u.id.clone(), u))
            .collect::<Vec<_>>();
        let mut entries = map
            .iter()
            .filter(|(id, u)| {
                u.key.starts_with(i.prefix.as_deref().unwrap_or(""))
                    && i.key_marker.as_ref().is_none_or(|m| {
                        u.key > *m
                            || (u.key == *m && i.upload_id_marker.as_ref().is_some_and(|n| id > n))
                    })
            })
            .map(|(id, u)| MultipartUpload {
                key: Some(u.key.clone()),
                upload_id: Some(id.clone()),
                initiated: Some((UNIX_EPOCH + Duration::from_secs(u.created)).into()),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| (&a.key, &a.upload_id).cmp(&(&b.key, &b.upload_id)));
        let max = i.max_uploads.unwrap_or(1000).clamp(0, 1000);
        let more = entries.len() > max as usize;
        entries.truncate(max as usize);
        Ok(Res::new(ListMultipartUploadsOutput {
            bucket: Some(i.bucket),
            prefix: i.prefix,
            max_uploads: Some(max),
            is_truncated: Some(more),
            next_key_marker: entries.last().and_then(|e| e.key.clone()),
            next_upload_id_marker: entries.last().and_then(|e| e.upload_id.clone()),
            uploads: Some(entries),
            ..Default::default()
        }))
    }
    async fn create_multipart_upload(
        &self,
        r: Req<CreateMultipartUploadInput>,
    ) -> R<Res<CreateMultipartUploadOutput>> {
        let i = r.input;
        self.path(&i.bucket, &i.key)?;

        let id = self.db.begin(&i.key).await.map_err(internal)?;
        Ok(Res::new(CreateMultipartUploadOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            upload_id: Some(id),
            ..Default::default()
        }))
    }
    async fn upload_part(&self, r: Req<UploadPartInput>) -> R<Res<UploadPartOutput>> {
        let i = r.input;
        self.path(&i.bucket, &i.key)?;
        if !(1..=10000).contains(&i.part_number) {
            return Err(Error::new(InvalidPart));
        }

        let j = &self.db.3.parts;
        let _guard = j.gate(&i.upload_id).read().await;
        let u = j
            .get(&i.upload_id, &i.key)
            .map_err(|_| Error::new(NoSuchUpload))?;
        let expected = i
            .content_length
            .map(|v| u64::try_from(v).map_err(|_| Error::new(InvalidArgument)))
            .transpose()?;
        let etag = ETag::Strong(
            self.db
                .part(
                    &u,
                    i.part_number,
                    i.body,
                    expected,
                    i.content_md5.as_deref(),
                )
                .await
                .map_err(internal)?,
        );
        Ok(Res::new(UploadPartOutput {
            e_tag: Some(etag),
            ..Default::default()
        }))
    }
    async fn abort_multipart_upload(
        &self,
        r: Req<AbortMultipartUploadInput>,
    ) -> R<Res<AbortMultipartUploadOutput>> {
        let i = r.input;
        self.path(&i.bucket, &i.key)?;
        let j = &self.db.3.parts;
        let _guard = j.gate(&i.upload_id).write().await;
        let u = j
            .get(&i.upload_id, &i.key)
            .map_err(|_| Error::new(NoSuchUpload))?;
        self.db.abort(&u).await.map_err(internal)?;
        Ok(Res::new(Default::default()))
    }
    async fn list_parts(&self, r: Req<ListPartsInput>) -> R<Res<ListPartsOutput>> {
        let i = r.input;
        self.path(&i.bucket, &i.key)?;
        let j = &self.db.3.parts;
        let _guard = j.gate(&i.upload_id).read().await;
        j.get(&i.upload_id, &i.key)
            .map_err(|_| Error::new(NoSuchUpload))?;
        let records = j.parts(&i.upload_id).map_err(internal)?;
        let max = i.max_parts.unwrap_or(1000).clamp(0, 1000);
        let mut parts = records
            .iter()
            .filter(|(n, _)| **n > i.part_number_marker.unwrap_or(0))
            .take(max as usize + 1)
            .map(|(&n, p)| Part {
                part_number: Some(n),
                size: Some(p.len as i64),
                e_tag: Some(ETag::Strong(p.tag.clone())),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let more = parts.len() > max as usize;
        if more {
            parts.pop();
        }
        Ok(Res::new(ListPartsOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            upload_id: Some(i.upload_id),
            max_parts: Some(max),
            is_truncated: Some(more),
            part_number_marker: i.part_number_marker,
            next_part_number_marker: parts.last().and_then(|p| p.part_number),
            parts: Some(parts),
            ..Default::default()
        }))
    }

    async fn complete_multipart_upload(
        &self,
        r: Req<CompleteMultipartUploadInput>,
    ) -> R<Res<CompleteMultipartUploadOutput>> {
        let i = r.input;
        let p = self.path(&i.bucket, &i.key)?;
        let requested = i
            .multipart_upload
            .and_then(|v| v.parts)
            .filter(|v| !v.is_empty() && v.len() <= 10000)
            .ok_or_else(|| Error::new(InvalidPart))?;

        let j = &self.db.3.parts;
        let _guard = j.gate(&i.upload_id).write().await;
        let u = j
            .get(&i.upload_id, &i.key)
            .map_err(|_| Error::new(NoSuchUpload))?;
        let records = j.parts(&i.upload_id).map_err(internal)?;
        let mut selected = vec![];
        let mut last = 0;
        for (idx, part) in requested.iter().enumerate() {
            let n = part.part_number.ok_or_else(|| Error::new(InvalidPart))?;
            if n <= last {
                return Err(Error::new(InvalidPartOrder));
            }
            let value = records
                .get(&n)
                .filter(|v| part.e_tag.as_ref().and_then(ETag::as_strong) == Some(&v.tag))
                .ok_or_else(|| Error::new(InvalidPart))?;
            if idx + 1 < requested.len() && value.len < 5 << 20 {
                return Err(Error::new(EntityTooSmall));
            }
            selected.push((n, value.tag.clone()));
            last = n;
        }
        let rule = self.publication(&p, i.if_match, i.if_none_match).await?;
        let (tag, rev) = self.db.assemble(&u, &selected, rule).await.map_err(publication_error)?;
        let etag = ETag::Strong(tag);
        self.tags.remember(p, rev, etag.clone());
        Ok(Res::new(CompleteMultipartUploadOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            e_tag: Some(etag),
            ..Default::default()
        }))
    }
}
fn conditions(
    tags: &Tags,
    p: &str,
    st: Option<&Stat>,
    yes: Option<IfMatch>,
    no: Option<IfNoneMatch>,
) -> bool {
    let matches =
        |c: ETagCondition| st.is_some_and(|s| c.is_any() || c.as_etag() == Some(&tags.get(p, s)));
    yes.is_none_or(matches) && !no.is_some_and(matches)
}
