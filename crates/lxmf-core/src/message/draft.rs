//! Checked mutable construction followed by consuming signature/finalization.
use super::*;
use rns_crypto::ed25519::Ed25519PrivateKey;
/// Mutable outbound semantics. This type cannot be submitted as a wire message.
/// ```compile_fail
/// use lxmf_core::message::LxMessageDraft;
/// fn send_unsigned(draft: LxMessageDraft) { let _ = draft.wire_bytes(); }
/// ```
#[derive(Debug, Clone)]
pub struct LxMessageDraft {
    destination: [u8; 16],
    source: [u8; 16],
    title: Bytes,
    content: Bytes,
    timestamp: f64,
    fields: BTreeMap<FieldId, FieldValue>,
    limits: MessageDecodeLimits,
    pub metadata: MessageMetadata,
    pub include_ticket: bool,
    pub outbound_ticket: Option<[u8; 16]>,
    pub stamp_cost: Option<f64>,
}
impl Deref for LxMessageDraft {
    type Target = MessageMetadata;
    fn deref(&self) -> &Self::Target {
        &self.metadata
    }
}
impl DerefMut for LxMessageDraft {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.metadata
    }
}
/// Frozen signed body awaiting its optional recipient stamp. Not a sendable type.
#[derive(Debug)]
pub struct SignedLxMessage {
    message: LxMessage,
    outbound_ticket: Option<[u8; 16]>,
    stamp_cost: Option<f64>,
}
impl Deref for SignedLxMessage {
    type Target = MessageMetadata;
    fn deref(&self) -> &Self::Target {
        &self.message.metadata
    }
}
impl DerefMut for SignedLxMessage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.message.metadata
    }
}
impl LxMessageDraft {
    pub fn new(
        destination: [u8; 16],
        source: [u8; 16],
        title: &str,
        content: &str,
        method: DeliveryMethod,
    ) -> Result<Self, MessageError> {
        Self::new_with_limits(
            destination,
            source,
            title,
            content,
            method,
            MessageDecodeLimits::default(),
        )
    }
    pub fn new_with_limits(
        destination: [u8; 16],
        source: [u8; 16],
        title: &str,
        content: &str,
        method: DeliveryMethod,
        limits: MessageDecodeLimits,
    ) -> Result<Self, MessageError> {
        limits.check_wire(
            title
                .len()
                .checked_add(content.len())
                .and_then(|n| n.checked_add(110))
                .ok_or_else(|| MessageError::PackFailed("length overflow".into()))?,
        )?;
        let draft = Self {
            destination,
            source,
            title: Bytes::copy_from_slice(title.as_bytes()),
            content: Bytes::copy_from_slice(content.as_bytes()),
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64(),
            fields: BTreeMap::new(),
            limits,
            metadata: MessageMetadata {
                method,
                ..MessageMetadata::default()
            },
            include_ticket: false,
            outbound_ticket: None,
            stamp_cost: None,
        };
        draft.checked_wire_len()?;
        Ok(draft)
    }
    pub fn destination_hash(&self) -> [u8; 16] {
        self.destination
    }
    pub fn source_hash(&self) -> [u8; 16] {
        self.source
    }
    pub fn timestamp(&self) -> f64 {
        self.timestamp
    }
    pub fn title_bytes(&self) -> &[u8] {
        &self.title
    }
    pub fn content_bytes(&self) -> &[u8] {
        &self.content
    }
    pub fn fields(&self) -> &BTreeMap<FieldId, FieldValue> {
        &self.fields
    }
    pub fn get_field(&self, id: impl Into<FieldId>) -> Option<&FieldValue> {
        self.fields.get(&id.into())
    }
    pub fn set_timestamp(&mut self, value: f64) -> Result<(), MessageError> {
        if !value.is_finite() {
            return Err(MessageError::PackFailed(
                "nonfinite outbound timestamp".into(),
            ));
        }
        self.timestamp = value;
        Ok(())
    }
    pub fn set_title(&mut self, value: &str) -> Result<(), MessageError> {
        self.set_text(value, true)
    }
    pub fn set_content(&mut self, value: &str) -> Result<(), MessageError> {
        self.set_text(value, false)
    }
    fn set_text(&mut self, value: &str, title: bool) -> Result<(), MessageError> {
        self.limits.check_wire(value.len())?;
        let next = Bytes::copy_from_slice(value.as_bytes());
        let old = if title {
            std::mem::replace(&mut self.title, next)
        } else {
            std::mem::replace(&mut self.content, next)
        };
        if let Err(e) = self.checked_wire_len() {
            if title {
                self.title = old
            } else {
                self.content = old
            };
            return Err(e);
        }
        Ok(())
    }
    pub fn set_field(
        &mut self,
        id: impl Into<FieldId>,
        bytes: impl Into<Bytes>,
    ) -> Result<(), MessageError> {
        self.set_field_value(id, FieldValue::Binary(bytes.into()))
    }
    pub fn set_msgpack_field(
        &mut self,
        id: impl Into<FieldId>,
        bytes: impl Into<Bytes>,
    ) -> Result<(), MessageError> {
        let value = EncodedFieldValue::canonical(bytes.into())?;
        self.insert_field(id.into(), FieldValue::MessagePack(value))
    }
    pub fn set_field_value(
        &mut self,
        id: impl Into<FieldId>,
        value: FieldValue,
    ) -> Result<(), MessageError> {
        let value = match value {
            FieldValue::MessagePack(v) => {
                FieldValue::MessagePack(EncodedFieldValue::canonical(v.into_bytes())?)
            }
            binary => binary,
        };
        self.insert_field(id.into(), value)
    }
    /// Encode one of this crate's media fields at its exact size, once.
    fn set_media_field<T: serde::Serialize>(
        &mut self,
        id: FieldId,
        value: &T,
        bytes: usize,
        name: usize,
    ) -> Result<(), MessageError> {
        self.limits.check_wire(bytes)?;
        // Two array headers, a str header and a bin header: at most 12 bytes.
        let mut encoded = Vec::with_capacity(bytes + name + 12);
        rmp_serde::encode::write(&mut encoded, value).map_err(packed)?;
        let value = EncodedFieldValue::trusted(encoded.into());
        self.insert_field(id, FieldValue::MessagePack(value))
    }
    fn insert_field(&mut self, id: FieldId, value: FieldValue) -> Result<(), MessageError> {
        if !self.fields.contains_key(&id) && self.fields.len() >= self.limits.max_top_level_fields {
            return Err(MessageError::TooManyFields);
        }
        let old = self.fields.insert(id, value);
        if let Err(e) = self.checked_wire_len() {
            match old {
                Some(v) => {
                    self.fields.insert(id, v);
                }
                None => {
                    self.fields.remove(&id);
                }
            };
            return Err(e);
        }
        Ok(())
    }
    pub fn remove_field(&mut self, id: impl Into<FieldId>) -> Option<FieldValue> {
        self.fields.remove(&id.into())
    }
    pub fn set_image_field(&mut self, format: &str, bytes: &[u8]) -> Result<(), MessageError> {
        let value = ImageFieldRef { format, bytes };
        self.set_media_field(FIELD_IMAGE.into(), &value, bytes.len(), format.len())
    }
    pub fn set_audio_field(&mut self, mode: u8, bytes: &[u8]) -> Result<(), MessageError> {
        let value = AudioFieldRef { mode, bytes };
        self.set_media_field(FIELD_AUDIO.into(), &value, bytes.len(), 0)
    }
    pub fn set_file_attachment_field(
        &mut self,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<(), MessageError> {
        let value = FileAttachmentsFieldRef { file_name, bytes };
        self.set_media_field(
            FIELD_FILE_ATTACHMENTS.into(),
            &value,
            bytes.len(),
            file_name.len(),
        )
    }
    /// Exact unsigned payload, for diagnostics; it is not a transmittable message.
    pub fn pack_payload(&self) -> Result<Vec<u8>, MessageError> {
        let size = self.checked_wire_len()?;
        let mut out = Vec::with_capacity(size - 96);
        self.write_payload(&mut out)?;
        Ok(out)
    }
    pub fn checked_wire_len(&self) -> Result<usize, MessageError> {
        if self.fields.len() > self.limits.max_top_level_fields {
            return Err(MessageError::TooManyFields);
        }
        let mut counter = CountingWriter::default();
        self.write_payload(&mut counter)?;
        let len = counter
            .bytes
            .checked_add(96)
            .ok_or_else(|| packed("length overflow"))?;
        self.limits.check_wire(len)?;
        Ok(len)
    }
    fn write_payload<W: Write>(&self, out: &mut W) -> Result<(), MessageError> {
        rmp::encode::write_array_len(out, 4).map_err(packed)?;
        rmp::encode::write_f64(out, self.timestamp).map_err(packed)?;
        write_bin(out, &self.title)?;
        write_bin(out, &self.content)?;
        rmp::encode::write_map_len(out, length(self.fields.len())?).map_err(packed)?;
        for (id, value) in &self.fields {
            if id.as_i128() >= 0 {
                rmp::encode::write_uint(out, u64::try_from(id.as_i128()).map_err(packed)?)
                    .map_err(packed)?;
            } else {
                rmp::encode::write_sint(out, i64::try_from(id.as_i128()).map_err(packed)?)
                    .map_err(packed)?;
            }
            match value {
                FieldValue::Binary(b) => write_bin(out, b)?,
                FieldValue::MessagePack(v) => out.write_all(v.encoded()).map_err(packed)?,
            }
        }
        Ok(())
    }
    pub fn sign(self, key: &Ed25519PrivateKey) -> Result<SignedLxMessage, MessageError> {
        self.sign_with(|bytes| Ok::<_, std::convert::Infallible>(key.sign(bytes)))
    }
    pub fn sign_with<F, E>(mut self, sign: F) -> Result<SignedLxMessage, MessageError>
    where
        F: FnOnce(&[u8]) -> Result<[u8; 64], E>,
        E: std::fmt::Display,
    {
        let size = self.checked_wire_len()?;
        let mut signed = Vec::with_capacity(size);
        signed.extend_from_slice(&self.destination);
        signed.extend_from_slice(&self.source);
        self.write_payload(&mut signed)?;
        // The payload now lives in `signed` alone.
        self.fields.clear();
        let id = sha256(&signed);
        signed.extend_from_slice(&id);
        let signature = sign(&signed).map_err(packed)?;
        // The wire in place: drop the id and open the signature after the
        // two hashes. `size` is exactly the wire length, so nothing moves.
        let payload_end = signed.len() - 32;
        signed.truncate(payload_end);
        signed.resize(size, 0);
        signed.copy_within(32..payload_end, 96);
        signed[32..96].copy_from_slice(&signature);
        let mut message = LxMessage::unpack_owned(signed.into(), self.limits)?;
        message.metadata = self.metadata;
        message.incoming = false;
        message.state = MessageState::Outbound;
        Ok(SignedLxMessage {
            message,
            outbound_ticket: self.outbound_ticket,
            stamp_cost: self.stamp_cost,
        })
    }
}
impl SignedLxMessage {
    pub(crate) fn restored(
        message: LxMessage,
        outbound_ticket: Option<[u8; 16]>,
        stamp_cost: Option<f64>,
    ) -> Self {
        Self {
            message,
            outbound_ticket,
            stamp_cost,
        }
    }
    /// Create a representation the caller can persist to resume delivery after
    /// a restart under the same ID. It retains the signing stamp cost as a floor;
    /// this method performs no file or database write.
    pub fn to_resumable(&self) -> ResumableLxMessage {
        ResumableLxMessage::new(&self.message.wire, self.stamp_cost)
    }
    pub fn timestamp(&self) -> f64 {
        self.message.timestamp()
    }
    /// Complete no-stamp wire length; finalization can add a recipient stamp.
    pub fn packed_len(&self) -> Result<usize, MessageError> {
        self.message.packed_len()
    }
    /// Signed payload length, without exposing sendable bytes before finalization.
    pub fn payload_len(&self) -> usize {
        self.message.wire_bytes().len() - 96
    }
    pub fn title_bytes(&self) -> &[u8] {
        self.message.title_bytes()
    }
    pub fn content_bytes(&self) -> &[u8] {
        self.message.content_bytes()
    }
    pub fn title_text(&self) -> std::borrow::Cow<'_, str> {
        self.message.title_text()
    }
    pub fn content_text(&self) -> std::borrow::Cow<'_, str> {
        self.message.content_text()
    }
    pub fn message_id(&self) -> [u8; 32] {
        self.message.message_id()
    }
    pub fn destination_hash(&self) -> [u8; 16] {
        self.message.destination_hash()
    }
    pub fn source_hash(&self) -> [u8; 16] {
        self.message.source_hash()
    }
    pub fn fields(&self) -> Fields<'_> {
        self.message.fields()
    }
    /// The first file attachment's name and bytes, borrowed from the wire.
    pub fn first_file_attachment(&self) -> Result<Option<(String, &[u8])>, MessageError> {
        self.message.first_file_attachment()
    }
    /// The image field's format and bytes, borrowed from the wire.
    pub fn image_attachment(&self) -> Result<Option<(String, &[u8])>, MessageError> {
        self.message.image_attachment()
    }
    /// The signed, unstamped message, for failing it without a stamp.
    pub fn into_unstamped(self) -> LxMessage {
        self.message
    }
    pub fn stamp_cost(&self) -> Option<f64> {
        self.stamp_cost
    }
    pub fn outbound_ticket(&self) -> Option<[u8; 16]> {
        self.outbound_ticket
    }
    /// Compute the optional recipient stamp without changing the signed body.
    /// Runs synchronously until the proof of work is found; a cost Python
    /// cannot generate is an error.
    pub fn generate_recipient_stamp(&self) -> Result<Option<RecipientStamp>, MessageError> {
        self.generate_recipient_stamp_with(&crate::stamper::StampControl::default())
    }
    /// [`Self::generate_recipient_stamp`], stopped by `ctl`'s cancel flag or deadline.
    pub fn generate_recipient_stamp_with(
        &self,
        ctl: &crate::stamper::StampControl,
    ) -> Result<Option<RecipientStamp>, MessageError> {
        if let Some(ticket) = self.outbound_ticket {
            let mut material = [0u8; 48];
            material[..16].copy_from_slice(&ticket);
            material[16..].copy_from_slice(&self.message_id());
            return Ok(Some(RecipientStamp::Ticket(truncated_hash(&material))));
        }
        let Some(cost) = self.stamp_cost else {
            return Ok(None);
        };
        let message_id = self.message_id();
        crate::stamp_events::generate_reported(
            crate::stamp_events::StampWork::Message { message_id },
            &message_id,
            cost,
            STAMP_WORKBLOCK_EXPAND_ROUNDS,
            ctl,
        )
        .map_err(packed)?
        .map(|(stamp, _)| Some(RecipientStamp::ProofOfWork(stamp)))
        .ok_or_else(|| packed("recipient stamp generation stopped"))
    }
    pub fn finalize(self, stamp: Option<RecipientStamp>) -> Result<LxMessage, MessageError> {
        self.try_finalize(stamp).map_err(|failed| failed.0)
    }
    /// [`Self::finalize`], returning the unstamped message with the error so
    /// the caller can still fail it.
    pub fn try_finalize(
        self,
        stamp: Option<RecipientStamp>,
    ) -> Result<LxMessage, Box<(MessageError, LxMessage)>> {
        let Some(stamp) = stamp else {
            return Ok(self.message);
        };
        match Self::stamped(&self.message, &stamp) {
            Ok(message) => Ok(message),
            Err(error) => Err(Box::new((error, self.message))),
        }
    }
    fn stamped(message: &LxMessage, stamp: &RecipientStamp) -> Result<LxMessage, MessageError> {
        let size = message
            .wire
            .len()
            .checked_add(2 + stamp.as_bytes().len())
            .ok_or_else(|| packed("length overflow"))?;
        message.limits.check_wire(size)?;
        let mut wire = Vec::with_capacity(size);
        wire.extend_from_slice(&message.wire);
        wire[96] = 0x95;
        write_bin(&mut wire, stamp.as_bytes())?;
        let mut stamped = LxMessage::unpack_owned(wire.into(), message.limits)?;
        debug_assert_eq!(stamped.message_id, message.message_id);
        stamped.metadata = message.metadata.clone();
        Ok(stamped)
    }
}
fn packed(error: impl std::fmt::Display) -> MessageError {
    MessageError::PackFailed(error.to_string())
}
fn length(value: usize) -> Result<u32, MessageError> {
    u32::try_from(value).map_err(packed)
}
fn write_bin<W: Write>(out: &mut W, bytes: &[u8]) -> Result<(), MessageError> {
    rmp::encode::write_bin_len(out, length(bytes.len())?).map_err(packed)?;
    out.write_all(bytes).map_err(packed)
}
