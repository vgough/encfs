use crate::crypto::cipher::Cipher;
use anyhow::{Context, Result};
use rust_i18n::t;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use tracing::debug;

/// Config format version
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigType {
    #[default]
    None,
    Prehistoric, // V1, V2 - not supported
    V3,          // .encfs3 - not supported
    V4,          // .encfs4 - legacy binary format
    V5,          // .encfs5 - binary format
    V6,          // .encfs6.xml - XML format
    V7,          // .encfs7 / .encfs7.pb - protobuf format with AEAD key wrap
}

impl ConfigType {
    /// The format a config file's name declares: the names in
    /// [`CONFIG_FILES`], `.encfs3`, and any name ending in `.encfs7` or
    /// `.encfs7.pb`. `None` for any other name.
    pub fn from_file_name(name: &str) -> Option<Self> {
        if name == ".encfs3" {
            return Some(Self::V3);
        }
        if name.ends_with(".encfs7") || name.ends_with(".encfs7.pb") {
            return Some(Self::V7);
        }
        CONFIG_FILES
            .iter()
            .find(|(file, _)| *file == name)
            .map(|(_, config_type)| *config_type)
    }
}

/// Key derivation function algorithm
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfAlgorithm {
    #[default]
    Pbkdf2, // PBKDF2-HMAC-SHA1 (legacy default)
    Argon2id, // Argon2id (recommended for new configs)
}

/// Name of the config property holding plaintext xattr prefixes, as shown to
/// users (see [`EncfsConfig::is_plaintext_xattr`]).
pub const PLAINTEXT_XATTR_PREFIX_PROPERTY: &str = "plaintext-xattr-prefix";

/// V7 protobuf file magic header ("ENCFS7\\0").
const V7_MAGIC: &[u8; 7] = b"ENCFS7\0";

/// The supported config files in a volume's root, with the format each
/// holds, newest first.
pub const CONFIG_FILES: &[(&str, ConfigType)] = &[
    (".encfs7", ConfigType::V7),
    (".encfs6.xml", ConfigType::V6),
    (".encfs5", ConfigType::V5),
    (".encfs4", ConfigType::V4),
];

#[derive(Debug, Deserialize)]
pub struct BoostSerialization {
    pub cfg: EncfsConfig,
}

/// How a V7 volume stores extended attributes (V4-V6 always pass them
/// through unencrypted, like C++ EncFS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XattrFormat {
    /// Names and values encrypted, names stored under `user.encfs.`, under an
    /// IV derived from a random seed kept on the same inode (see
    /// [`crate::xattr_name::IV_SEED_NAME`]), so renames leave them untouched.
    #[default]
    Encrypted,
    /// Names and values passed through unchanged.
    Plaintext,
    /// Encrypted under each entry's path IV, as earlier builds wrote them (the
    /// wire zero value). Not implemented by this build: extended attributes
    /// are unavailable on such a volume, and the attributes it holds are
    /// left untouched for an earlier build to read. See
    /// [`EncfsConfig::xattrs_available`].
    EncryptedPathIv,
}

/// How a V7 volume stores symlink targets (V4-V6 always use the legacy path
/// form, like C++ EncFS). See `symlink_target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkFormat {
    /// The whole target encrypted as one name under the link's path IV.
    #[default]
    EncryptedName,
    /// The C++ EncFS path form, independent of the link's location.
    LegacyPath,
}

/// Why [`EncfsConfig::read_file_iv`] couldn't give a file's IV.
#[derive(Debug)]
pub enum FileIvError {
    /// Reading the header failed.
    Io(std::io::Error),
    /// The file ends inside its header.
    ShortHeader,
    /// The header doesn't decrypt under the path IV given.
    Header(anyhow::Error),
}

impl std::fmt::Display for FileIvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The cause is the error's `source`, which `{:#}` prints.
            Self::Io(_) => f.write_str("reading the file header"),
            Self::ShortHeader => f.write_str("the file is shorter than its header"),
            Self::Header(_) => f.write_str("decrypting the file header"),
        }
    }
}

impl std::error::Error for FileIvError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::ShortHeader => None,
            Self::Header(e) => Some(e.as_ref()),
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Clone)]
#[serde(rename_all = "camelCase")]
pub struct EncfsConfig {
    /// Config format type (not serialized, set during load)
    #[serde(skip, default)]
    pub config_type: ConfigType,

    pub creator: String,
    pub version: i32, // Was sub_version

    #[serde(rename = "cipherAlg")]
    pub cipher_iface: Interface,

    #[serde(rename = "nameAlg")]
    pub name_iface: Interface,

    pub key_size: i32,
    pub block_size: i32,

    #[serde(rename = "encodedKeyData", with = "base64_serde")]
    pub key_data: Vec<u8>,

    #[serde(rename = "saltData", with = "base64_serde")]
    pub salt: Vec<u8>,

    #[serde(rename = "kdfIterations")]
    pub kdf_iterations: i32,

    #[serde(rename = "desiredKDFDuration")]
    pub desired_kdf_duration: i64,

    /// Key derivation function algorithm (defaults to PBKDF2 for backward compatibility)
    #[serde(rename = "kdfAlgorithm", default, with = "kdf_algorithm_serde")]
    pub kdf_algorithm: KdfAlgorithm,

    /// Argon2 memory cost in KiB (only used when kdf_algorithm is Argon2id)
    #[serde(rename = "argon2MemoryCost", default)]
    pub argon2_memory_cost: Option<u32>,

    /// Argon2 time cost (iterations, only used when kdf_algorithm is Argon2id)
    #[serde(rename = "argon2TimeCost", default)]
    pub argon2_time_cost: Option<u32>,

    /// Argon2 parallelism (threads, only used when kdf_algorithm is Argon2id)
    #[serde(rename = "argon2Parallelism", default)]
    pub argon2_parallelism: Option<u32>,

    #[serde(rename = "plainData", default)]
    pub plain_data: bool,

    #[serde(rename = "blockMACBytes", default)]
    pub block_mac_bytes: i32,

    #[serde(rename = "blockMACRandBytes", default)]
    pub block_mac_rand_bytes: i32,

    // Unique IV for each file. If enabled then each file has a unique IV
    // stored in the file header.
    #[serde(rename = "uniqueIV", default)]
    pub unique_iv: bool,

    // IV chaining from path to file IV. If enabled then the file IV depends on
    // the path IV, so renaming an encrypted file will make it unreadable.
    #[serde(rename = "externalIVChaining", default)]
    pub external_iv_chaining: bool,

    // IV chaining for path components: file or directory IV is computed
    // from parent directory IV + name.
    #[serde(rename = "chainedNameIV", default)]
    pub chained_name_iv: bool,

    // Per-directory name IVs (V7 only): the IV for the names inside a
    // directory comes from a random `.encfs.diriv` sidecar file in that
    // ciphertext directory instead of from the parent path, so a directory
    // rename is a single rename(2). Mutually exclusive with `chained_name_iv`;
    // see `crate::diriv`. The V6 XML format cannot express it.
    #[serde(skip, default)]
    pub directory_iv: bool,

    // Allow sparse files (holes).
    #[serde(rename = "allowHoles", default)]
    pub allow_holes: bool,

    // Widen the AES-GCM-SIV per-file IV from 64 to 96 bits (V7 only). Requires
    // unique_iv and AES-GCM-SIV block mode; see `validate()`. Absent in every
    // pre-existing config (V4-V6 and pre-this-ADR V7), so it defaults to false
    // and those configs keep decrypting byte-for-byte unchanged.
    #[serde(rename = "wideFileIV", default)]
    pub wide_file_iv: bool,

    // How a V7 volume stores extended attributes and symlink targets. V4-V6
    // always use the plaintext/legacy-path forms and must leave these at the
    // default. `encfsctl passwd --upgrade` sets the legacy forms so an
    // upgraded volume's existing data stays readable; see `encrypts_xattrs()`
    // and `uses_legacy_symlink_targets()`.
    #[serde(skip, default)]
    pub xattr_format: XattrFormat,
    #[serde(skip, default)]
    pub symlink_format: SymlinkFormat,

    // Extended attribute name prefixes whose attributes a V7 volume with
    // encrypted xattrs stores unencrypted, under their own names (see
    // `is_plaintext_xattr()`). Kept sorted and free of duplicates. Stored as
    // configurable properties in the V7 config; V4-V6 can't express them.
    #[serde(skip, default)]
    pub plaintext_xattr_prefixes: Vec<String>,

    /// Effective V7 minimum-reader version (never the raw wire value, which
    /// may be 0 meaning `V7_BASE_CONFIG_VERSION`). Zero/unused for non-V7
    /// configs. Not serialized: V7 configs are built directly rather than via
    /// serde, and V4-V6 have no equivalent field.
    #[serde(skip, default)]
    pub minimum_reader_version: u32,

    /// Config hash for V7 AEAD AAD (set on load, not serialized).
    #[serde(skip, default)]
    pub config_hash: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize, Default, Clone, PartialEq)]
pub struct Interface {
    pub name: String,
    pub major: i32,
    pub minor: i32,
    #[serde(skip, default)]
    pub age: i32,
}

impl Interface {
    pub fn from_config_var(var: &mut crate::config_binary::ConfigVar) -> Result<Self> {
        let name = var.read_string()?;
        let major = var.read_int()?;
        let minor = var.read_int()?;
        let age = var.read_int()?;
        Ok(Self {
            name,
            major,
            minor,
            age,
        })
    }
}

mod base64_serde {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        // Remove newlines and whitespace if present
        let s = s.replace(['\n', '\r', ' ', '\t'], "");
        BASE64.decode(s).map_err(serde::de::Error::custom)
    }
}

mod kdf_algorithm_serde {
    use super::KdfAlgorithm;
    use serde::{Deserialize, Deserializer};

    pub fn deserialize<'de, D>(deserializer: D) -> Result<KdfAlgorithm, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = Option::<String>::deserialize(deserializer)?;
        match s.as_deref() {
            None | Some("pbkdf2") => Ok(KdfAlgorithm::Pbkdf2),
            Some("argon2id") => Ok(KdfAlgorithm::Argon2id),
            Some(other) => Err(serde::de::Error::custom(format!(
                "Unknown KDF algorithm: {}",
                other
            ))),
        }
    }
}

impl EncfsConfig {
    /// Returns a new V7 config with standard settings (AES-256, Base32 block
    /// naming, per-directory name IVs, Argon2id). `encfsctl new` switches
    /// to stream naming on case-sensitive filesystems.
    /// New V7 configs default to AES-GCM-SIV block mode (16-byte tag per block).
    /// Caller must set random salt and call set_v7_key before save, and must
    /// create the volume root's `.encfs.diriv` (see `crate::diriv`), unless
    /// it switches to chained names with [`EncfsConfig::use_chained_name_iv`].
    pub fn standard_v7() -> Self {
        Self {
            config_type: ConfigType::V7,
            creator: "encfs-rust".to_string(),
            version: crate::constants::DEFAULT_CONFIG_VERSION,
            cipher_iface: Interface {
                name: "ssl/aes".to_string(),
                major: 3,
                minor: 0,
                age: 0,
            },
            name_iface: Interface {
                name: "nameio/block32".to_string(),
                major: 4,
                minor: 0,
                age: 0,
            },
            key_size: 256,
            block_size: crate::constants::DEFAULT_BLOCK_SIZE,
            key_data: vec![],
            salt: vec![0u8; crate::constants::DEFAULT_SALT_SIZE],
            kdf_iterations: 0,
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Argon2id,
            argon2_memory_cost: Some(crate::constants::DEFAULT_ARGON2_MEMORY_COST),
            argon2_time_cost: Some(crate::constants::DEFAULT_ARGON2_TIME_COST),
            argon2_parallelism: Some(crate::constants::DEFAULT_ARGON2_PARALLELISM),
            plain_data: false,
            block_mac_bytes: crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES as i32,
            block_mac_rand_bytes: 0,
            unique_iv: true,
            external_iv_chaining: true,
            chained_name_iv: false,
            directory_iv: true,
            allow_holes: true,
            wide_file_iv: true,
            xattr_format: Default::default(),
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION,
            config_hash: None,
        }
    }

    /// Switches a V7 config from per-directory name IVs (the default for new
    /// volumes) to names chained from the path, the earlier V7 default.
    /// Reverse mode needs this, since it has nowhere to keep sidecar files, as
    /// do volumes that readers predating directory IV mode must open.
    /// Recomputes `minimum_reader_version` for the remaining features.
    pub fn use_chained_name_iv(&mut self) {
        self.directory_iv = false;
        self.chained_name_iv = true;
        self.minimum_reader_version = self.required_v7_reader_version();
    }

    /// Loads the config at `path`, in the format its file name declares
    /// ([`ConfigType::from_file_name`]).
    pub fn load(path: &Path) -> Result<Self> {
        let filename = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        Self::load_with_type(path, ConfigType::from_file_name(filename))
    }

    /// Loads the config at `path` as [`Self::from_bytes`] does, whatever its
    /// name: for a copy saved under another one, such as a sync tool's
    /// conflict copy of `.encfs4`.
    pub fn load_with_type(path: &Path, hint: Option<ConfigType>) -> Result<Self> {
        let mut file = File::open(path).context("Failed to open config file")?;
        let mut content_bytes = Vec::new();
        file.read_to_end(&mut content_bytes)
            .context("Failed to read config file")?;
        Self::from_bytes(&content_bytes, hint)
    }

    /// Parses a config file's contents. The contents decide where they can:
    /// V7 has a magic header and V6 is XML. `hint`, the format the file is
    /// meant to hold, settles the rest: V3 is refused, V7 is parsed as such
    /// without its header, and V4, which nothing in its bytes tells from
    /// V5, is parsed as V4. Anything else not V6 is parsed as V5.
    pub fn from_bytes(content_bytes: &[u8], hint: Option<ConfigType>) -> Result<Self> {
        if content_bytes.starts_with(V7_MAGIC) {
            return Self::load_v7(content_bytes);
        }
        match hint {
            Some(ConfigType::V3) => {
                return Err(anyhow::anyhow!(
                    "{}",
                    t!("lib.error_version3_not_supported")
                ));
            }
            Some(ConfigType::V7) => return Self::load_v7(content_bytes),
            _ => {}
        }

        // Try load as XML first (current format - V6)
        // Requires valid UTF-8.
        if let Ok(content_str) = std::str::from_utf8(content_bytes) {
            match quick_xml::de::from_str::<BoostSerialization>(content_str) {
                Ok(wrapper) => {
                    let mut cfg = wrapper.cfg;
                    cfg.config_type = ConfigType::V6;
                    cfg.validate()?;
                    return Ok(cfg);
                }
                Err(e) => {
                    // Helpful for debugging why XML load failed, but avoid printing from a library.
                    debug!("Failed to parse XML config: {e}");
                }
            }
        }

        if hint == Some(ConfigType::V4) {
            return Self::load_v4(content_bytes);
        }
        Self::load_v5(content_bytes)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        // Basic sanity checks to avoid negative sizes turning into huge `u64` via casts.
        if self.plain_data {
            return Err(anyhow::anyhow!(
                "plainData=1 is not supported by this implementation"
            ));
        }
        // Only these filename codecs are implemented. Anything else (such as
        // C++ `nameio/null`) would otherwise fall back to stream encoding,
        // failing to read existing names and writing names C++ cannot read.
        if !matches!(
            self.name_iface.name.as_str(),
            "nameio/stream" | "nameio/block" | "nameio/block32"
        ) {
            return Err(anyhow::anyhow!(
                "Filename encoding {:?} is not supported by this implementation",
                self.name_iface.name
            ));
        }
        if self.key_size <= 0 || self.key_size % 8 != 0 {
            return Err(anyhow::anyhow!(
                "Invalid keySize {} (must be positive and a multiple of 8)",
                self.key_size
            ));
        }
        if self.block_size <= 0 {
            return Err(anyhow::anyhow!(
                "Invalid blockSize {} (must be positive)",
                self.block_size
            ));
        }
        let legacy_max = crate::crypto::block::LEGACY_MAX_BLOCK_MAC_BYTES as i32;
        let gcm_siv_tag = crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES as i32;
        if self.block_mac_bytes < 0 {
            return Err(anyhow::anyhow!(
                "Invalid blockMACBytes {} (must be >= 0)",
                self.block_mac_bytes
            ));
        }
        if self.config_type == ConfigType::V7 {
            if self.block_mac_bytes > legacy_max && self.block_mac_bytes != gcm_siv_tag {
                return Err(anyhow::anyhow!(
                    "Invalid V7 blockMACBytes {} (must be in 0..={} for legacy mode, or {} for AES-GCM-SIV mode)",
                    self.block_mac_bytes,
                    legacy_max,
                    gcm_siv_tag
                ));
            }
        } else if self.block_mac_bytes > legacy_max {
            return Err(anyhow::anyhow!(
                "Invalid blockMACBytes {} (must be in 0..={})",
                self.block_mac_bytes,
                legacy_max
            ));
        }
        if self.block_mac_rand_bytes < 0 {
            return Err(anyhow::anyhow!(
                "Invalid blockMACRandBytes {} (must be >= 0)",
                self.block_mac_rand_bytes
            ));
        }
        if self.block_mac_rand_bytes != 0 {
            return Err(anyhow::anyhow!(
                "blockMACRandBytes={} is not supported yet",
                self.block_mac_rand_bytes
            ));
        }
        let block_overhead = match self.block_mode() {
            crate::crypto::block::BlockMode::Legacy => self.block_mac_bytes,
            crate::crypto::block::BlockMode::AesGcmSiv => {
                if self.config_type != ConfigType::V7 {
                    return Err(anyhow::anyhow!(
                        "AES-GCM-SIV block mode is only supported in V7 configs"
                    ));
                }
                if self.cipher_iface.name != "ssl/aes" {
                    return Err(anyhow::anyhow!(
                        "V7 AES-GCM-SIV block mode requires ssl/aes cipher (got {})",
                        self.cipher_iface.name
                    ));
                }
                if self.key_size != 128 && self.key_size != 256 {
                    return Err(anyhow::anyhow!(
                        "V7 AES-GCM-SIV block mode requires keySize 128 or 256 (got {})",
                        self.key_size
                    ));
                }
                gcm_siv_tag
            }
        };
        if block_overhead + self.block_mac_rand_bytes >= self.block_size {
            return Err(anyhow::anyhow!(
                "Invalid block header sizes: blockSize={} blockMACBytes={} blockMACRandBytes={}",
                self.block_size,
                block_overhead,
                self.block_mac_rand_bytes
            ));
        }
        if self.wide_file_iv
            && (!self.unique_iv || self.block_mode() != crate::crypto::block::BlockMode::AesGcmSiv)
        {
            return Err(anyhow::anyhow!(
                "wideFileIV requires uniqueIV=true and AES-GCM-SIV block mode"
            ));
        }
        let default_formats = self.xattr_format == XattrFormat::default()
            && self.symlink_format == SymlinkFormat::default();
        if !default_formats && self.config_type != ConfigType::V7 {
            return Err(anyhow::anyhow!(
                "xattr and symlink storage formats only apply to V7 configs"
            ));
        }
        if !self.plaintext_xattr_prefixes.is_empty() {
            if self.config_type != ConfigType::V7 || self.xattr_format != XattrFormat::Encrypted {
                return Err(anyhow::anyhow!(
                    "plaintext xattr prefixes only apply to V7 configs with encrypted xattrs"
                ));
            }
            for prefix in &self.plaintext_xattr_prefixes {
                Self::check_plaintext_xattr_prefix(prefix)?;
            }
        }
        if self.directory_iv && self.config_type != ConfigType::V7 {
            return Err(anyhow::anyhow!(
                "directory IV mode only applies to V7 configs"
            ));
        }
        if self.directory_iv && self.chained_name_iv {
            return Err(anyhow::anyhow!(
                "directory IV mode and chainedNameIV are mutually exclusive"
            ));
        }
        if self.config_type == ConfigType::V7 {
            let max_required = self.required_v7_reader_version();
            if self.minimum_reader_version < max_required {
                return Err(anyhow::anyhow!(
                    "V7 minimum reader version {} is too low for the enabled features (requires >= {})",
                    self.minimum_reader_version,
                    max_required
                ));
            }
            if self.minimum_reader_version > crate::constants::V7_CURRENT_CONFIG_VERSION {
                return Err(anyhow::anyhow!(
                    "V7 minimum reader version {} exceeds what this build supports (through {})",
                    self.minimum_reader_version,
                    crate::constants::V7_CURRENT_CONFIG_VERSION
                ));
            }
        }
        if self.kdf_iterations < 0 {
            return Err(anyhow::anyhow!(
                "Invalid kdfIterations {} (must be >= 0)",
                self.kdf_iterations
            ));
        }

        // Validate Argon2 parameters if using Argon2id
        if self.kdf_algorithm == KdfAlgorithm::Argon2id {
            if self.argon2_memory_cost.is_none()
                || self.argon2_time_cost.is_none()
                || self.argon2_parallelism.is_none()
            {
                return Err(anyhow::anyhow!(
                    "Argon2id algorithm requires argon2MemoryCost, argon2TimeCost, and argon2Parallelism to be set"
                ));
            }

            let memory_cost = self.argon2_memory_cost.unwrap();
            let time_cost = self.argon2_time_cost.unwrap();
            let parallelism = self.argon2_parallelism.unwrap();

            if memory_cost < 8 {
                return Err(anyhow::anyhow!(
                    "Invalid argon2MemoryCost {} (must be at least 8 KiB)",
                    memory_cost
                ));
            }
            if time_cost < 1 {
                return Err(anyhow::anyhow!(
                    "Invalid argon2TimeCost {} (must be at least 1)",
                    time_cost
                ));
            }
            if parallelism < 1 {
                return Err(anyhow::anyhow!(
                    "Invalid argon2Parallelism {} (must be at least 1)",
                    parallelism
                ));
            }
        }

        Ok(())
    }

    /// Load V4 format config (.encfs4)
    /// V4 is an older binary format with minimal fields and hardcoded defaults
    fn load_v4(data: &[u8]) -> Result<Self> {
        let reader = crate::config_binary::ConfigReader::new(data)?;

        // V4 has: cipher, keySize, blockSize, keyData
        // All other values use defaults
        let mut cipher_iface = Interface::default();
        if let Some(mut var) = reader.get("cipher") {
            cipher_iface = Interface::from_config_var(&mut var)?;
        }

        let key_size = reader
            .get("keySize")
            .ok_or_else(|| anyhow::anyhow!("Missing keySize"))?
            .read_int()?;

        let block_size = reader
            .get("blockSize")
            .ok_or_else(|| anyhow::anyhow!("Missing blockSize"))?
            .read_int()?;

        let key_data = reader
            .get("keyData")
            .ok_or_else(|| anyhow::anyhow!("Missing keyData"))?
            .read_u8_vector()?;

        // V4 defaults - stream name encoding
        let name_iface = Interface {
            name: "nameio/stream".to_string(),
            major: 1,
            minor: 0,
            age: 0,
        };

        let cfg = EncfsConfig {
            config_type: ConfigType::V4,
            creator: "EncFS 1.0.x".to_string(),
            version: 0, // V4 didn't have subVersion
            cipher_iface,
            name_iface,
            key_size,
            block_size,
            key_data,
            salt: vec![],      // V4 didn't have salt
            kdf_iterations: 0, // V4 didn't have PBKDF2 iterations
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Pbkdf2, // V4 uses legacy KDF
            argon2_memory_cost: None,
            argon2_time_cost: None,
            argon2_parallelism: None,
            plain_data: false,
            block_mac_bytes: 0,
            block_mac_rand_bytes: 0,
            unique_iv: false,
            external_iv_chaining: false,
            chained_name_iv: false,
            directory_iv: false,
            allow_holes: false,
            wide_file_iv: false,
            xattr_format: Default::default(),
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: 0,
            config_hash: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load V5 format config (.encfs5)
    fn load_v5(data: &[u8]) -> Result<Self> {
        let reader = crate::config_binary::ConfigReader::new(data)?;

        let sub_version = reader
            .get("subVersion")
            .ok_or_else(|| anyhow::anyhow!("Missing subVersion"))?
            .read_int_default(0);

        if sub_version < crate::constants::V5_MIN_SUBVERSION {
            return Err(anyhow::anyhow!("Unsupported old version: {}", sub_version));
        }

        let creator = reader
            .get("creator")
            .ok_or_else(|| anyhow::anyhow!("Missing creator"))?
            .read_string()?;

        let mut cipher_iface = Interface::default();
        if let Some(mut var) = reader.get("cipher") {
            cipher_iface = Interface::from_config_var(&mut var)?;
        }

        let mut name_iface = Interface::default();
        if let Some(mut var) = reader.get("naming") {
            name_iface = Interface::from_config_var(&mut var)?;
        }

        let key_size = reader
            .get("keySize")
            .ok_or_else(|| anyhow::anyhow!("Missing keySize"))?
            .read_int()?;

        let block_size = reader
            .get("blockSize")
            .ok_or_else(|| anyhow::anyhow!("Missing blockSize"))?
            .read_int()?;

        let key_data = reader
            .get("keyData")
            .ok_or_else(|| anyhow::anyhow!("Missing keyData"))?
            .read_u8_vector()?;

        let unique_iv = reader
            .get("uniqueIV")
            .map(|mut v| v.read_bool(false))
            .unwrap_or(false);
        let chained_name_iv = reader
            .get("chainedIV")
            .map(|mut v| v.read_bool(false))
            .unwrap_or(false);
        let external_iv_chaining = reader
            .get("externalIV")
            .map(|mut v| v.read_bool(false))
            .unwrap_or(false);
        let block_mac_bytes = reader
            .get("blockMACBytes")
            .map(|mut v| v.read_int_default(0))
            .unwrap_or(0);
        let block_mac_rand_bytes = reader
            .get("blockMACRandBytes")
            .map(|mut v| v.read_int_default(0))
            .unwrap_or(0);

        let cfg = EncfsConfig {
            config_type: ConfigType::V5,
            creator,
            version: sub_version,
            cipher_iface,
            name_iface,
            key_size,
            block_size,
            key_data,
            salt: vec![],      // V5 didn't have salt
            kdf_iterations: 0, // V5 didn't have PBKDF2 iterations
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Pbkdf2, // V5 uses legacy KDF
            argon2_memory_cost: None,
            argon2_time_cost: None,
            argon2_parallelism: None,
            plain_data: false,
            block_mac_bytes,
            block_mac_rand_bytes,
            unique_iv,
            external_iv_chaining,
            chained_name_iv,
            directory_iv: false,
            allow_holes: false,
            wide_file_iv: false,
            xattr_format: Default::default(),
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: 0,
            config_hash: None,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Decode V7 protobuf bytes (with optional magic header) into raw Config.
    /// Used by load_v7 and by encfsctl info --raw.
    pub fn decode_v7_proto(data: &[u8]) -> Result<crate::config_proto::Config> {
        use crate::config_proto::Config;
        use prost::Message;

        let proto_bytes = if data.starts_with(V7_MAGIC) {
            &data[V7_MAGIC.len()..]
        } else {
            data
        };
        Config::decode(proto_bytes).context("Failed to decode V7 config")
    }

    /// Load raw V7 protobuf from a path (for encfsctl info --raw).
    pub fn load_v7_proto(path: &Path) -> Result<crate::config_proto::Config> {
        let data = std::fs::read(path).context("Failed to read config file")?;
        Self::decode_v7_proto(&data)
    }

    /// Load V7 protobuf format (.encfs7 or *.encfs7.pb)
    fn load_v7(data: &[u8]) -> Result<Self> {
        let proto = Self::decode_v7_proto(data)?;

        // Version gate first: before config-hash verification or interpreting
        // any feature fields, so a config requiring a future version fails
        // with a dedicated error instead of being misread or misclassified as
        // corrupted. Wire 0 means the base version, since every V7 config
        // written before this field existed omits it.
        let effective_min_reader = Self::check_v7_reader_version(
            proto.minimum_reader_version,
            crate::constants::V7_CURRENT_CONFIG_VERSION,
        )?;

        let argon2 = proto
            .argon2
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("V7 config requires Argon2 KDF"))?;
        let name_encoding = proto
            .name_encoding
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("V7 config requires name_encoding"))?;

        let computed_hash = Self::v7_config_hash_from_proto(&proto);
        if !proto.config_hash.is_empty() && proto.config_hash != computed_hash {
            anyhow::bail!("V7 config hash mismatch (tampered or corrupted)");
        }
        let config_hash = if proto.config_hash.is_empty() {
            computed_hash
        } else {
            proto.config_hash.clone()
        };

        let key_data = proto.encrypted_key;
        let (
            cipher_iface,
            key_size,
            block_size,
            block_mac_bytes,
            block_mac_rand_bytes,
            unique_iv,
            wide_file_iv,
        ) = match proto.cipher {
            None => {
                anyhow::bail!("V7 config requires a cipher");
            }
            Some(crate::config_proto::config::Cipher::Legacy(ref cipher)) => {
                // BlockCipherAlgorithm::Aes = 1, Blowfish = 2.
                let cipher_iface = match cipher.algorithm {
                    1 => Interface {
                        name: "ssl/aes".to_string(),
                        major: 3,
                        minor: 0,
                        age: 0,
                    },
                    2 => Interface {
                        name: "ssl/blowfish".to_string(),
                        major: 0,
                        minor: 0,
                        age: 0,
                    },
                    _ => anyhow::bail!("V7: unsupported block cipher algorithm"),
                };

                // Backward compatibility: older V7 configs could encode AES-GCM-SIV via
                // the legacy cipher message using the 16-byte per-block tag sentinel.
                let inferred_aead_from_mac = cipher.block_mac_bytes
                    == crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES as i32;
                let block_mac_bytes = if inferred_aead_from_mac {
                    crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES as i32
                } else {
                    cipher.block_mac_bytes
                };

                (
                    cipher_iface,
                    cipher.key_size,
                    cipher.block_size,
                    block_mac_bytes,
                    cipher.block_mac_rand_bytes,
                    cipher.unique_iv,
                    // The legacy message (including the AES-GCM-SIV-via-sentinel
                    // backward-compatibility path) never carries a wide file IV.
                    false,
                )
            }
            Some(crate::config_proto::config::Cipher::GcmSiv(ref cipher)) => (
                Interface {
                    name: "ssl/aes".to_string(),
                    major: 3,
                    minor: 0,
                    age: 0,
                },
                cipher.key_size,
                cipher.block_size,
                crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES as i32,
                0,
                cipher.unique_iv,
                // Unrecognized wire values fall back to the zero variant
                // (64-bit) rather than erroring here; a future width value
                // must raise minimum_reader_version so unaware readers are
                // rejected by the version gate above instead of reaching
                // this point.
                match crate::config_proto::FileIvWidth::try_from(cipher.file_iv_width)
                    .unwrap_or(crate::config_proto::FileIvWidth::FileIvWidth64)
                {
                    crate::config_proto::FileIvWidth::FileIvWidth64 => false,
                    crate::config_proto::FileIvWidth::FileIvWidth96 => true,
                },
            ),
        };

        // NameEncodingMode::Stream = 1, Block = 2, Block32 = 3. Unspecified
        // (0) has always meant stream; any other value is a newer mode this
        // build can't interpret, so refuse rather than misread names.
        let name_iface = match name_encoding.mode {
            0 | 1 => Interface {
                name: "nameio/stream".to_string(),
                major: 2,
                minor: 0,
                age: 0,
            },
            2 => Interface {
                name: "nameio/block".to_string(),
                major: 4,
                minor: 0,
                age: 0,
            },
            3 => Interface {
                name: "nameio/block32".to_string(),
                major: 4,
                minor: 0,
                age: 0,
            },
            other => anyhow::bail!("V7: unsupported name encoding mode {}", other),
        };

        // Unknown values are rejected rather than defaulted, as for the
        // storage formats below: misreading a newer mode would misread names.
        let directory_iv = {
            use crate::config_proto::DirectoryIvMode;
            match DirectoryIvMode::try_from(name_encoding.directory_iv) {
                Ok(DirectoryIvMode::None) => false,
                Ok(DirectoryIvMode::Sidecar) => true,
                Err(_) => anyhow::bail!(
                    "V7: unsupported directory IV mode {}",
                    name_encoding.directory_iv
                ),
            }
        };

        let allow_holes = proto
            .feature_flags
            .as_ref()
            .map(|f| f.allow_holes)
            .unwrap_or(false);
        // Unknown values are rejected rather than defaulted: a new format
        // must also raise minimum_reader_version, so reaching here with one
        // means the config is inconsistent. A config without feature flags
        // predates them, so it holds the wire zero values.
        let (xattr_format, symlink_format) = match proto.feature_flags.as_ref() {
            None => (XattrFormat::EncryptedPathIv, SymlinkFormat::EncryptedName),
            Some(f) => {
                use crate::config_proto::{SymlinkFormat as WireSymlink, XattrFormat as WireXattr};
                let xattr = match WireXattr::try_from(f.xattr_format) {
                    Ok(WireXattr::EncryptedInodeIv) => XattrFormat::Encrypted,
                    Ok(WireXattr::EncryptedPathIv) => XattrFormat::EncryptedPathIv,
                    Ok(WireXattr::Plaintext) => XattrFormat::Plaintext,
                    Err(_) => anyhow::bail!("V7: unsupported xattr format {}", f.xattr_format),
                };
                let symlink = match WireSymlink::try_from(f.symlink_format) {
                    Ok(WireSymlink::EncryptedName) => SymlinkFormat::EncryptedName,
                    Ok(WireSymlink::LegacyPath) => SymlinkFormat::LegacyPath,
                    Err(_) => {
                        anyhow::bail!("V7: unsupported symlink format {}", f.symlink_format)
                    }
                };
                (xattr, symlink)
            }
        };

        // As for the formats above, a kind this build doesn't know is refused:
        // ignoring it could store attributes in a form the config forbids.
        let mut plaintext_xattr_prefixes = Vec::new();
        for property in &proto.properties {
            use crate::config_proto::PropertyKind;
            match PropertyKind::try_from(property.kind) {
                Ok(PropertyKind::PlaintextXattrPrefix) => {
                    plaintext_xattr_prefixes.push(property.value.clone())
                }
                Ok(PropertyKind::Unspecified) | Err(_) => {
                    anyhow::bail!("V7: unsupported config property kind {}", property.kind)
                }
            }
        }
        plaintext_xattr_prefixes.sort();
        plaintext_xattr_prefixes.dedup();

        let cfg = EncfsConfig {
            config_type: ConfigType::V7,
            creator: "encfs-rust".to_string(),
            version: crate::constants::DEFAULT_CONFIG_VERSION,
            cipher_iface,
            name_iface,
            key_size,
            block_size,
            key_data,
            salt: argon2.salt.clone(),
            kdf_iterations: 0,
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Argon2id,
            argon2_memory_cost: Some(argon2.memory_cost_kib),
            argon2_time_cost: Some(argon2.time_cost),
            argon2_parallelism: Some(argon2.parallelism),
            plain_data: false,
            block_mac_bytes,
            block_mac_rand_bytes,
            unique_iv,
            external_iv_chaining: name_encoding.external_iv_chaining,
            chained_name_iv: name_encoding.chained_name_iv,
            directory_iv,
            allow_holes,
            wide_file_iv,
            xattr_format,
            symlink_format,
            plaintext_xattr_prefixes,
            minimum_reader_version: effective_min_reader,
            config_hash: Some(config_hash),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Derive cipher from config and password.
    ///
    /// Calls `validate()` first, then dispatches on the config format version.
    /// The `match` is exhaustive on purpose: adding a new `ConfigType` variant
    /// forces a decision here rather than silently falling through the legacy
    /// key-derivation path.
    pub fn get_cipher(&self, password: &str) -> Result<Box<dyn Cipher>> {
        use crate::crypto::ssl::SslCipher;
        use zeroize::Zeroize;

        self.validate()?;
        let cipher = SslCipher::new(&self.cipher_iface, self.key_size)?;

        let key_len = usize::try_from(self.key_size / 8)
            .map_err(|_| anyhow::anyhow!("Unsupported key size {}", self.key_size))?;
        let iv_len = cipher.iv_len();

        // Recover the decrypted volume-key blob according to the config version.
        let mut volume_key_blob = match self.config_type {
            // V7: AEAD-wrapped key, Argon2id user key, config hash as AAD.
            ConfigType::V7 => self.derive_v7_volume_key(password)?,
            // V4/V5/V6: legacy KDF + EncFS key-wrap through the stream cipher.
            ConfigType::V4 | ConfigType::V5 | ConfigType::V6 => {
                self.derive_legacy_volume_key(&cipher, password, key_len, iv_len)?
            }
            ConfigType::None | ConfigType::Prehistoric | ConfigType::V3 => {
                return Err(anyhow::anyhow!(
                    "Unsupported config version {:?} (only V4-V7 can derive a cipher)",
                    self.config_type
                ));
            }
        };

        let result = self.keyed_cipher(cipher, &volume_key_blob);
        volume_key_blob.zeroize();
        result
    }

    /// The volume's cipher, given its volume key directly: the key followed
    /// by its IV, as `get_cipher` unwraps it. For tests, which build volumes
    /// under a fixed key without a password.
    pub fn cipher_with_volume_key(&self, volume_key: &[u8]) -> Result<Box<dyn Cipher>> {
        use crate::crypto::ssl::SslCipher;
        self.keyed_cipher(
            SslCipher::new(&self.cipher_iface, self.key_size)?,
            volume_key,
        )
    }

    /// Installs `volume_key` (key, then IV) in `cipher` and applies this
    /// config's name and file IV settings.
    fn keyed_cipher(
        &self,
        mut cipher: crate::crypto::ssl::SslCipher,
        volume_key: &[u8],
    ) -> Result<Box<dyn Cipher>> {
        let key_len = usize::try_from(self.key_size / 8)
            .map_err(|_| anyhow::anyhow!("Unsupported key size {}", self.key_size))?;
        let iv_len = cipher.iv_len();
        if volume_key.len() < key_len + iv_len {
            return Err(anyhow::anyhow!("Decrypted key blob too short"));
        }
        cipher.set_key(
            &volume_key[..key_len],
            &volume_key[key_len..key_len + iv_len],
        );
        cipher.set_name_encoding(&self.name_iface);
        cipher.set_wide_file_iv(self.wide_file_iv);
        // C++ EncFS drops the IV from the filename MAC when names are not
        // chained. V7 is Rust-only and has always mixed in a zero IV, so keep
        // that to stay readable for existing `--no-chained-iv` V7 volumes.
        cipher.set_name_mac_includes_iv(self.chained_name_iv || self.config_type == ConfigType::V7);
        Ok(Box::new(cipher))
    }

    /// V7 volume-key recovery: derive an Argon2id user key and AEAD-decrypt the
    /// wrapped volume key, binding the config hash as additional authenticated
    /// data. Returns the decrypted volume-key blob; the caller installs it into
    /// the cipher and zeroizes it.
    fn derive_v7_volume_key(&self, password: &str) -> Result<Vec<u8>> {
        use zeroize::Zeroize;

        let aad = self
            .config_hash
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("V7 config missing config_hash"))?;
        let mut user_key = self.v7_user_key(password)?;
        let volume_key_blob =
            crate::crypto::aead::decrypt(user_key.as_slice(), aad, &self.key_data);
        user_key.zeroize();
        volume_key_blob
    }

    /// The Argon2id key a V7 config's volume key is wrapped under.
    fn v7_user_key(&self, password: &str) -> Result<Vec<u8>> {
        crate::crypto::ssl::SslCipher::derive_key_argon2id(
            password,
            &self.salt,
            self.argon2_memory_cost
                .unwrap_or(crate::constants::DEFAULT_ARGON2_MEMORY_COST),
            self.argon2_time_cost
                .unwrap_or(crate::constants::DEFAULT_ARGON2_TIME_COST),
            self.argon2_parallelism
                .unwrap_or(crate::constants::DEFAULT_ARGON2_PARALLELISM),
            crate::crypto::aead::AEAD_KEY_LEN,
        )
    }

    /// V4/V5/V6 volume-key recovery: derive the user key with the configured KDF
    /// (PBKDF2 with iterations, the iteration-less legacy BytesToKey path, or
    /// Argon2id) and unwrap the volume key through the legacy EncFS key-wrap.
    /// Returns the decrypted volume-key blob.
    fn derive_legacy_volume_key(
        &self,
        cipher: &dyn Cipher,
        password: &str,
        key_len: usize,
        iv_len: usize,
    ) -> Result<Vec<u8>> {
        use crate::crypto::ssl::SslCipher;
        use zeroize::Zeroize;

        let user_key_len = key_len + iv_len;

        // Derive the user key based on the configured KDF algorithm.
        let mut user_key_blob = match self.kdf_algorithm {
            KdfAlgorithm::Pbkdf2 => {
                if self.kdf_iterations > 0 {
                    SslCipher::derive_key(password, &self.salt, self.kdf_iterations, user_key_len)?
                } else {
                    SslCipher::derive_key_legacy(password, key_len, iv_len)?
                }
            }
            KdfAlgorithm::Argon2id => {
                let memory_cost = self
                    .argon2_memory_cost
                    .unwrap_or(crate::constants::DEFAULT_ARGON2_MEMORY_COST);
                let time_cost = self
                    .argon2_time_cost
                    .unwrap_or(crate::constants::DEFAULT_ARGON2_TIME_COST);
                let parallelism = self
                    .argon2_parallelism
                    .unwrap_or(crate::constants::DEFAULT_ARGON2_PARALLELISM);

                SslCipher::derive_key_argon2id(
                    password,
                    &self.salt,
                    memory_cost,
                    time_cost,
                    parallelism,
                    user_key_len,
                )?
            }
        };

        // Split user_key_blob into key and IV.
        let user_key = &user_key_blob[..key_len];
        let user_iv = &user_key_blob[key_len..];

        // Decrypt the volume key (key-wrap variant matches the KDF path).
        let volume_key_blob =
            if self.kdf_iterations > 0 || self.kdf_algorithm == KdfAlgorithm::Argon2id {
                cipher.decrypt_key(&self.key_data, user_key, user_iv)?
            } else {
                cipher.decrypt_key_legacy(&self.key_data, user_key, user_iv)?
            };
        user_key_blob.zeroize();

        Ok(volume_key_blob)
    }

    /// The lowest V7 minimum-reader version that can interpret every feature
    /// this config uses.
    pub fn required_v7_reader_version(&self) -> u32 {
        // The formats every config before the feature flags implied.
        let default_formats = self.xattr_format == XattrFormat::EncryptedPathIv
            && self.symlink_format == SymlinkFormat::default();
        if !self.plaintext_xattr_prefixes.is_empty() {
            crate::constants::V7_CONFIG_PROPERTIES_CONFIG_VERSION
        } else if self.xattr_format == XattrFormat::Encrypted {
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        } else if self.directory_iv {
            crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION
        } else if !default_formats || self.name_iface.name == "nameio/block32" {
            crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION
        } else if self.wide_file_iv {
            crate::constants::V7_WIDE_FILE_IV_CONFIG_VERSION
        } else {
            crate::constants::V7_BASE_CONFIG_VERSION
        }
    }

    /// Whether extended attributes are stored encrypted. Only V7 does this,
    /// unless its `xattr_format` is `Plaintext`; legacy (V4-V6) volumes pass
    /// attributes through unchanged, as C++ EncFS does, so both
    /// implementations see the same attributes. True also for the path-IV
    /// format this build doesn't implement (see
    /// [`EncfsConfig::xattrs_available`]): its stored attributes are still
    /// encrypted, and a rename that copies an entry carries them across.
    pub fn encrypts_xattrs(&self) -> bool {
        self.config_type == ConfigType::V7 && self.xattr_format != XattrFormat::Plaintext
    }

    /// Whether the extended attribute `name`, as seen through the mount, is
    /// stored unencrypted under its own name because it starts with one of
    /// the volume's plaintext prefixes. Names under
    /// [`crate::xattr_name::PREFIX`] never are, so they can't collide with
    /// the stored form of an encrypted attribute or with its IV seed. Only
    /// meaningful when [`EncfsConfig::encrypts_xattrs`] holds.
    pub fn is_plaintext_xattr(&self, name: &[u8]) -> bool {
        !name.starts_with(crate::xattr_name::PREFIX.as_bytes())
            && self
                .plaintext_xattr_prefixes
                .iter()
                .any(|prefix| name.starts_with(prefix.as_bytes()))
    }

    /// Checks that `prefix` can be a plaintext xattr prefix: not empty, no
    /// NUL, and not inside encfs's own [`crate::xattr_name::PREFIX`]
    /// namespace, where it could never match.
    pub fn check_plaintext_xattr_prefix(prefix: &str) -> Result<()> {
        if prefix.is_empty() {
            anyhow::bail!(
                "{}",
                t!(
                    "lib.property_value_empty",
                    property = PLAINTEXT_XATTR_PREFIX_PROPERTY
                )
            );
        }
        if prefix.contains('\0') {
            anyhow::bail!(
                "{}",
                t!(
                    "lib.property_value_nul",
                    property = PLAINTEXT_XATTR_PREFIX_PROPERTY,
                    value = prefix.escape_debug()
                )
            );
        }
        if prefix.starts_with(crate::xattr_name::PREFIX) {
            anyhow::bail!(
                "{}",
                t!(
                    "lib.property_value_reserved",
                    property = PLAINTEXT_XATTR_PREFIX_PROPERTY,
                    value = prefix,
                    reserved = crate::xattr_name::PREFIX
                )
            );
        }
        Ok(())
    }

    /// Adds a plaintext xattr prefix (see [`EncfsConfig::is_plaintext_xattr`])
    /// and raises `minimum_reader_version` as needed. Returns false if the
    /// prefix was already set. The caller must re-wrap the volume key
    /// ([`EncfsConfig::set_v7_key`]) before saving, since the key is bound to
    /// the config's contents.
    pub fn add_plaintext_xattr_prefix(&mut self, prefix: &str) -> Result<bool> {
        Self::check_plaintext_xattr_prefix(prefix)?;
        if self.config_type != ConfigType::V7 || self.xattr_format != XattrFormat::Encrypted {
            anyhow::bail!(
                "{}",
                t!(
                    "lib.property_unsupported",
                    property = PLAINTEXT_XATTR_PREFIX_PROPERTY
                )
            );
        }
        match self
            .plaintext_xattr_prefixes
            .binary_search_by(|p| p.as_str().cmp(prefix))
        {
            Ok(_) => Ok(false),
            Err(at) => {
                self.plaintext_xattr_prefixes.insert(at, prefix.to_string());
                self.minimum_reader_version = self
                    .minimum_reader_version
                    .max(self.required_v7_reader_version());
                Ok(true)
            }
        }
    }

    /// Removes a plaintext xattr prefix, lowering `minimum_reader_version`
    /// when no property needs it any more. Returns false if the prefix wasn't
    /// set. As for [`EncfsConfig::add_plaintext_xattr_prefix`], the volume key
    /// must be re-wrapped before saving.
    pub fn remove_plaintext_xattr_prefix(&mut self, prefix: &str) -> bool {
        let before = self.plaintext_xattr_prefixes.len();
        self.plaintext_xattr_prefixes.retain(|p| p != prefix);
        if self.plaintext_xattr_prefixes.len() == before {
            return false;
        }
        if self.plaintext_xattr_prefixes.is_empty()
            && self.minimum_reader_version == crate::constants::V7_CONFIG_PROPERTIES_CONFIG_VERSION
        {
            self.minimum_reader_version = self.required_v7_reader_version();
        }
        true
    }

    /// Recovers a V7 volume key with `password`, for re-wrapping it after a
    /// config change ([`EncfsConfig::set_v7_key`]). Call before changing the
    /// config: the key is bound to the config hash it was wrapped under.
    pub fn v7_volume_key(&self, password: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        if self.config_type != ConfigType::V7 {
            anyhow::bail!("v7_volume_key only applies to V7 config");
        }
        Ok(zeroize::Zeroizing::new(
            self.derive_v7_volume_key(password)?,
        ))
    }

    /// Whether this build can read and write the volume's extended
    /// attributes. Not on a V7 volume whose config names the path-IV format
    /// of earlier builds: its attributes are left as they are, so going back
    /// to such a build finds them intact, and none are stored in another
    /// format beside them.
    pub fn xattrs_available(&self) -> bool {
        !(self.config_type == ConfigType::V7 && self.xattr_format == XattrFormat::EncryptedPathIv)
    }

    /// A warning for the user when extended attributes are unavailable on
    /// this volume (see [`EncfsConfig::xattrs_available`]).
    pub fn legacy_xattr_warning(&self) -> Option<String> {
        (!self.xattrs_available()).then(|| t!("lib.legacy_xattr_format").to_string())
    }

    /// Whether symlink targets use the C++ EncFS path encoding (see
    /// `symlink_target`) rather than V7's single name under the link's path IV.
    pub fn uses_legacy_symlink_targets(&self) -> bool {
        self.config_type != ConfigType::V7 || self.symlink_format == SymlinkFormat::LegacyPath
    }

    /// Whether a symlink's stored target depends on the symlink's own path IV,
    /// so moving the link requires re-encrypting the target.
    pub fn symlink_target_depends_on_path(&self) -> bool {
        !self.uses_legacy_symlink_targets() && self.path_iv_varies()
    }

    /// Whether an entry's path IV changes with its name: the chain value
    /// with `chained_name_iv`, the entry IV in directory IV mode. Otherwise
    /// every path IV is 0.
    pub fn path_iv_varies(&self) -> bool {
        self.chained_name_iv || self.directory_iv
    }

    /// The IV a file's contents are bound to through external IV chaining:
    /// its path IV, or 0 without chaining.
    pub fn external_iv(&self, path_iv: u64) -> u64 {
        if self.external_iv_chaining {
            path_iv
        } else {
            0
        }
    }

    /// Whether a file without a header (`unique_iv` off) is encrypted under
    /// its path IV. V7 binds such files to their path through external IV
    /// chaining, which `encfsr` relies on. V4–V6 files use IV 0, as in C++
    /// EncFS, which only ever applies external chaining to the header (and
    /// never writes it without one).
    fn headerless_iv_from_path(&self) -> bool {
        self.config_type == ConfigType::V7 && self.external_iv_chaining
    }

    /// The file IV of a file without a header (`unique_iv` off), whose path
    /// IV is `path_iv`: the path IV on V7 volumes with external IV
    /// chaining, otherwise 0.
    pub fn headerless_file_iv(&self, path_iv: u64) -> crate::crypto::file_iv::FileIv {
        crate::crypto::file_iv::FileIv::from_u64(if self.headerless_iv_from_path() {
            path_iv
        } else {
            0
        })
    }

    /// The file IV of `file`, a file whose path IV is `path_iv`: decrypted
    /// from its header, or [`EncfsConfig::headerless_file_iv`] without one.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn read_file_iv(
        &self,
        cipher: &dyn Cipher,
        file: &impl crate::crypto::file::ReadAt,
        path_iv: u64,
    ) -> std::result::Result<crate::crypto::file_iv::FileIv, FileIvError> {
        let header_size = self.header_size() as usize;
        if header_size == 0 {
            return Ok(self.headerless_file_iv(path_iv));
        }
        let mut header = vec![0u8; header_size];
        let mut filled = 0;
        while filled < header_size {
            match file.read_at(&mut header[filled..], filled as u64) {
                Ok(0) => return Err(FileIvError::ShortHeader),
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(FileIvError::Io(e)),
            }
        }
        cipher
            .decrypt_header(&mut header, self.external_iv(path_iv))
            .map_err(FileIvError::Header)
    }

    /// Whether a regular file's stored bytes depend on its path, so moving
    /// it to another name means re-encrypting its header (with `unique_iv`)
    /// or every block (without).
    pub fn file_contents_depend_on_path(&self) -> bool {
        let chained = if self.unique_iv {
            self.external_iv_chaining
        } else {
            self.headerless_iv_from_path()
        };
        chained && self.path_iv_varies()
    }

    /// Whether the stored names of a directory's children depend on the
    /// directory's own path, so moving it means renaming everything below.
    /// Directory IV mode keeps the names IV in the directory's sidecar.
    pub fn children_depend_on_path(&self) -> bool {
        self.chained_name_iv && !self.directory_iv
    }

    pub fn header_size(&self) -> u64 {
        if !self.unique_iv {
            0
        } else if self.wide_file_iv {
            12
        } else {
            8
        }
    }

    /// The V7 version gate: maps the raw wire `minimum_reader_version` to its
    /// effective version and rejects it when it exceeds `supported`, the
    /// highest version the reader implements (`V7_CURRENT_CONFIG_VERSION` for
    /// this build; a parameter so tests can stand in for older readers).
    fn check_v7_reader_version(raw: u32, supported: u32) -> Result<u32> {
        let effective = Self::effective_v7_min_reader_version(raw);
        if effective > supported {
            anyhow::bail!(
                "V7 config requires reader version {}; this build supports through {}",
                effective,
                supported
            );
        }
        Ok(effective)
    }

    /// Maps a raw V7 `minimum_reader_version` wire value to its effective
    /// version: 0 (the pre-field default) means `V7_BASE_CONFIG_VERSION`.
    pub fn effective_v7_min_reader_version(raw: u32) -> u32 {
        if raw == 0 {
            crate::constants::V7_BASE_CONFIG_VERSION
        } else {
            raw
        }
    }

    /// Returns grouped file codec parameters for constructing `FileDecoder`/`FileEncoder`.
    pub fn file_codec_params(&self) -> crate::crypto::file::FileCodecParams {
        crate::crypto::file::FileCodecParams {
            header_size: self.header_size(),
            block_size: self.block_size as u64,
            block_mac_bytes: self.block_mac_bytes as u64,
            block_mode: self.block_mode(),
            allow_holes: self.allow_holes,
        }
    }

    pub fn block_mode(&self) -> crate::crypto::block::BlockMode {
        let block_mac = u64::try_from(self.block_mac_bytes.max(0)).unwrap_or(0);
        crate::crypto::block::BlockMode::from_config(self.config_type, block_mac)
    }

    pub fn block_overhead_bytes(&self) -> u64 {
        let block_mac = u64::try_from(self.block_mac_bytes.max(0)).unwrap_or(0);
        self.block_mode().overhead_bytes(block_mac)
    }

    /// Creates a default configuration useful for testing
    pub fn test_default() -> Self {
        Self {
            config_type: ConfigType::V6,
            creator: "test".to_string(),
            version: crate::constants::DEFAULT_CONFIG_VERSION,
            cipher_iface: Interface {
                name: "ssl/aes".to_string(),
                major: 3,
                minor: 0,
                age: 0,
            },
            name_iface: Interface {
                name: "nameio/stream".to_string(),
                major: 2,
                minor: 1,
                age: 0,
            },
            key_size: 192,
            block_size: 1024,
            key_data: vec![],
            salt: vec![],
            kdf_iterations: 0,
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Pbkdf2,
            argon2_memory_cost: None,
            argon2_time_cost: None,
            argon2_parallelism: None,
            plain_data: false,
            block_mac_bytes: 8,
            block_mac_rand_bytes: 0,
            unique_iv: true,
            external_iv_chaining: false,
            chained_name_iv: true,
            directory_iv: false,
            allow_holes: false,
            wide_file_iv: false,
            xattr_format: Default::default(),
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: 0,
            config_hash: None,
        }
    }
}

impl EncfsConfig {
    /// Saves the configuration to a file.
    /// Supports XML (V6) and protobuf (V7) based on config type or file extension.
    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let ext = path.extension().and_then(|s| s.to_str());
        let is_v7_path = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s == ".encfs7" || s.ends_with(".encfs7.pb") || s.ends_with(".encfs7"))
            .unwrap_or(false);

        if self.config_type == ConfigType::V7 || is_v7_path {
            self.save_v7(path)
        } else if self.config_type == ConfigType::V6 && ext == Some("xml") {
            self.save_xml(path)
        } else {
            Err(anyhow::anyhow!(
                "Binary config format (V5) save not yet implemented"
            ))
        }
    }

    /// Saves the configuration file as XML, emulating the Boost Serialization format
    /// used for V6 configs.
    fn save_xml(&self, path: &Path) -> Result<()> {
        let file = File::create(path).context("Failed to create config file")?;
        let mut writer = std::io::BufWriter::new(file);

        let root = xml_ser::BoostSerializationRoot::from_config(self);

        // Write XML header and DOCTYPE manually as quick-xml doesn't support custom DOCTYPE well
        // with the default serializer, and we want exact control over the format.
        writer.write_all(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")?;
        writer.write_all(b"<!DOCTYPE boost_serialization>\n")?;

        let mut xml_buffer = String::new();
        let mut serializer = quick_xml::se::Serializer::new(&mut xml_buffer);
        serializer.indent(' ', 4);

        root.serialize(serializer)
            .context("Failed to serialize XML")?;

        writer.write_all(xml_buffer.as_bytes())?;

        // Append a newline at the end
        writer.write_all(b"\n")?;

        // Ensure the file is safely on disk
        let file = writer.into_inner().context("flush failed")?;
        file.sync_all().context("fsync failed")?;

        Ok(())
    }

    /// Encrypts the volume key with AEAD and sets key_data and config_hash for V7.
    /// Call this before save() when creating a new V7 config or changing the password.
    pub fn set_v7_key(&mut self, password: &str, volume_key_blob: &[u8]) -> Result<()> {
        use crate::crypto::aead;
        use crate::crypto::ssl::SslCipher;

        if self.config_type != ConfigType::V7 {
            anyhow::bail!("set_v7_key only applies to V7 config");
        }
        self.validate()?;
        let memory_cost = self
            .argon2_memory_cost
            .ok_or_else(|| anyhow::anyhow!("V7 requires Argon2 params"))?;
        let time_cost = self
            .argon2_time_cost
            .ok_or_else(|| anyhow::anyhow!("V7 requires Argon2 params"))?;
        let parallelism = self
            .argon2_parallelism
            .ok_or_else(|| anyhow::anyhow!("V7 requires Argon2 params"))?;

        let proto = self.encfs_config_to_proto_v7();
        let config_hash = Self::v7_config_hash_from_proto(&proto);

        let user_key = SslCipher::derive_key_argon2id(
            password,
            &self.salt,
            memory_cost,
            time_cost,
            parallelism,
            aead::AEAD_KEY_LEN,
        )?;

        let encrypted_key = aead::encrypt(user_key.as_slice(), &config_hash, volume_key_blob)?;

        self.key_data = encrypted_key;
        self.config_hash = Some(config_hash);
        Ok(())
    }

    /// Saves the configuration as V7 protobuf (AEAD-wrapped key already in key_data).
    fn save_v7(&self, path: &Path) -> Result<()> {
        use prost::Message;

        let mut proto = self.encfs_config_to_proto_v7();
        let expected_hash = Self::v7_config_hash_from_proto(&proto);
        let stored_hash = self
            .config_hash
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("V7 config missing config_hash; call set_v7_key"))?;
        if stored_hash.as_slice() != expected_hash.as_slice() {
            anyhow::bail!("V7 config hash mismatch; call set_v7_key before saving");
        }
        proto.config_hash = expected_hash;
        let buf = proto.encode_to_vec();
        let file = File::create(path).context("Failed to create config file")?;
        let mut writer = std::io::BufWriter::new(file);
        writer
            .write_all(V7_MAGIC)
            .context("Failed to write V7 magic")?;
        writer
            .write_all(&buf)
            .context("Failed to write V7 config")?;

        // Ensure the file is safely on disk
        let file = writer.into_inner().context("flush failed")?;
        file.sync_all().context("fsync failed")?;

        Ok(())
    }

    /// Builds V7 protobuf Config from EncfsConfig (key_data is used as encrypted_key).
    fn encfs_config_to_proto_v7(&self) -> crate::config_proto::Config {
        use crate::config_proto::{
            AesGcmSivBlockCipher, Argon2Kdf, BasicBlockCipher, BlockCipherAlgorithm, Config,
            ConfigProperty, DirectoryIvMode, FeatureFlags, FileIvWidth, NameEncoding,
            NameEncodingMode, PropertyKind,
        };

        let algorithm = match self.cipher_iface.name.as_str() {
            "ssl/aes" => BlockCipherAlgorithm::Aes as i32,
            "ssl/blowfish" => BlockCipherAlgorithm::Blowfish as i32,
            _ => BlockCipherAlgorithm::Aes as i32,
        };

        let cipher = match self.block_mode() {
            crate::crypto::block::BlockMode::Legacy => Some(
                crate::config_proto::config::Cipher::Legacy(BasicBlockCipher {
                    algorithm,
                    key_size: self.key_size,
                    block_size: self.block_size,
                    block_mac_bytes: self.block_mac_bytes,
                    block_mac_rand_bytes: self.block_mac_rand_bytes,
                    unique_iv: self.unique_iv,
                }),
            ),
            crate::crypto::block::BlockMode::AesGcmSiv => Some(
                crate::config_proto::config::Cipher::GcmSiv(AesGcmSivBlockCipher {
                    key_size: self.key_size,
                    block_size: self.block_size,
                    unique_iv: self.unique_iv,
                    file_iv_width: if self.wide_file_iv {
                        FileIvWidth::FileIvWidth96
                    } else {
                        FileIvWidth::FileIvWidth64
                    } as i32,
                }),
            ),
        };

        let mode = match self.name_iface.name.as_str() {
            "nameio/block" => NameEncodingMode::Block,
            "nameio/block32" => NameEncodingMode::Block32,
            _ => NameEncodingMode::Stream,
        } as i32;

        let name_encoding = Some(NameEncoding {
            mode,
            chained_name_iv: self.chained_name_iv,
            external_iv_chaining: self.external_iv_chaining,
            directory_iv: if self.directory_iv {
                DirectoryIvMode::Sidecar
            } else {
                DirectoryIvMode::None
            } as i32,
        });

        let argon2 = (self.argon2_memory_cost.is_some()
            && self.argon2_time_cost.is_some()
            && self.argon2_parallelism.is_some())
        .then(|| Argon2Kdf {
            salt: self.salt.clone(),
            memory_cost_kib: self.argon2_memory_cost.unwrap_or(0),
            time_cost: self.argon2_time_cost.unwrap_or(0),
            parallelism: self.argon2_parallelism.unwrap_or(0),
        });

        let feature_flags = Some(FeatureFlags {
            allow_holes: self.allow_holes,
            xattr_format: match self.xattr_format {
                XattrFormat::Encrypted => crate::config_proto::XattrFormat::EncryptedInodeIv,
                XattrFormat::EncryptedPathIv => crate::config_proto::XattrFormat::EncryptedPathIv,
                XattrFormat::Plaintext => crate::config_proto::XattrFormat::Plaintext,
            } as i32,
            symlink_format: match self.symlink_format {
                SymlinkFormat::EncryptedName => crate::config_proto::SymlinkFormat::EncryptedName,
                SymlinkFormat::LegacyPath => crate::config_proto::SymlinkFormat::LegacyPath,
            } as i32,
        });

        // Wire 0 means the base version (pre-existing V7 configs never wrote
        // this field), so a base-version config re-encodes as 0 to keep its
        // protobuf bytes and config hash readable by pre-change tools.
        let minimum_reader_version =
            if self.minimum_reader_version <= crate::constants::V7_BASE_CONFIG_VERSION {
                0
            } else {
                self.minimum_reader_version
            };

        Config {
            encrypted_key: self.key_data.clone(),
            argon2,
            cipher,
            name_encoding,
            feature_flags,
            config_hash: self.config_hash.clone().unwrap_or_default(),
            minimum_reader_version,
            properties: self
                .plaintext_xattr_prefixes
                .iter()
                .map(|prefix| ConfigProperty {
                    kind: PropertyKind::PlaintextXattrPrefix as i32,
                    value: prefix.clone(),
                })
                .collect(),
        }
    }

    /// Computes the V7 config hash (SHA-256 of protobuf with encrypted_key and config_hash cleared).
    fn v7_config_hash_from_proto(proto: &crate::config_proto::Config) -> Vec<u8> {
        use prost::Message;
        use sha2::{Digest, Sha256};

        let mut proto_for_hash = proto.clone();
        proto_for_hash.encrypted_key = Vec::new();
        proto_for_hash.config_hash = Vec::new();
        let config_bytes = proto_for_hash.encode_to_vec();
        Sha256::digest(&config_bytes).to_vec()
    }
}

mod xml_ser {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize)]
    #[serde(rename = "boost_serialization")]
    pub struct BoostSerializationRoot<'a> {
        #[serde(rename = "@signature")]
        signature: &'static str,
        #[serde(rename = "@version")]
        version: &'static str,

        cfg: EncfsConfigXml<'a>,
    }

    impl<'a> BoostSerializationRoot<'a> {
        pub fn from_config(config: &'a EncfsConfig) -> Self {
            Self {
                signature: "serialization::archive",
                version: "7",
                cfg: EncfsConfigXml::from_config(config),
            }
        }
    }

    #[derive(Serialize)]
    struct EncfsConfigXml<'a> {
        #[serde(rename = "@class_id")]
        class_id: &'static str,
        #[serde(rename = "@tracking_level")]
        tracking_level: &'static str,
        #[serde(rename = "@version")]
        version_attr: &'static str,

        version: i32,
        creator: &'a str,

        #[serde(rename = "cipherAlg")]
        cipher_alg: InterfaceXml<'a>,

        #[serde(rename = "nameAlg")]
        name_alg: InterfaceXml<'a>,

        #[serde(rename = "keySize")]
        key_size: i32,

        #[serde(rename = "blockSize")]
        block_size: i32,

        #[serde(rename = "plainData")]
        plain_data: u8,

        #[serde(rename = "uniqueIV")]
        unique_iv: u8,

        #[serde(rename = "chainedNameIV")]
        chained_name_iv: u8,

        #[serde(rename = "externalIVChaining")]
        external_iv_chaining: u8,

        #[serde(rename = "blockMACBytes")]
        block_mac_bytes: i32,

        #[serde(rename = "blockMACRandBytes")]
        block_mac_rand_bytes: i32,

        #[serde(rename = "allowHoles")]
        allow_holes: u8,

        #[serde(rename = "encodedKeySize")]
        encoded_key_size: usize,

        #[serde(rename = "encodedKeyData")]
        encoded_key_data: Base64Xml<'a>,

        #[serde(rename = "saltLen")]
        salt_len: usize,

        #[serde(rename = "saltData")]
        salt_data: Base64Xml<'a>,

        #[serde(rename = "kdfIterations")]
        kdf_iterations: i32,

        #[serde(rename = "desiredKDFDuration")]
        desired_kdf_duration: i64,

        #[serde(rename = "kdfAlgorithm", skip_serializing_if = "Option::is_none")]
        kdf_algorithm: Option<&'static str>,

        #[serde(rename = "argon2MemoryCost", skip_serializing_if = "Option::is_none")]
        argon2_memory_cost: Option<u32>,

        #[serde(rename = "argon2TimeCost", skip_serializing_if = "Option::is_none")]
        argon2_time_cost: Option<u32>,

        #[serde(rename = "argon2Parallelism", skip_serializing_if = "Option::is_none")]
        argon2_parallelism: Option<u32>,
    }

    impl<'a> EncfsConfigXml<'a> {
        fn from_config(config: &'a EncfsConfig) -> Self {
            let (kdf_algorithm, argon2_memory_cost, argon2_time_cost, argon2_parallelism) =
                match config.kdf_algorithm {
                    KdfAlgorithm::Pbkdf2 => (None, None, None, None),
                    KdfAlgorithm::Argon2id => (
                        Some("argon2id"),
                        config.argon2_memory_cost,
                        config.argon2_time_cost,
                        config.argon2_parallelism,
                    ),
                };

            Self {
                class_id: "0",
                tracking_level: "0",
                version_attr: "20",
                version: config.version,
                creator: &config.creator,
                cipher_alg: InterfaceXml::new(&config.cipher_iface, "1"),
                name_alg: InterfaceXml::new(&config.name_iface, "0"),
                key_size: config.key_size,
                block_size: config.block_size,
                plain_data: if config.plain_data { 1 } else { 0 },
                unique_iv: if config.unique_iv { 1 } else { 0 },
                chained_name_iv: if config.chained_name_iv { 1 } else { 0 },
                external_iv_chaining: if config.external_iv_chaining { 1 } else { 0 },
                block_mac_bytes: config.block_mac_bytes,
                block_mac_rand_bytes: config.block_mac_rand_bytes,
                allow_holes: if config.allow_holes { 1 } else { 0 },
                encoded_key_size: config.key_data.len(),
                encoded_key_data: Base64Xml {
                    data: &config.key_data,
                },
                salt_len: config.salt.len(),
                salt_data: Base64Xml { data: &config.salt },
                kdf_iterations: config.kdf_iterations,
                desired_kdf_duration: config.desired_kdf_duration,
                kdf_algorithm,
                argon2_memory_cost,
                argon2_time_cost,
                argon2_parallelism,
            }
        }
    }

    #[derive(Serialize)]
    struct InterfaceXml<'a> {
        #[serde(rename = "@class_id", skip_serializing_if = "Option::is_none")]
        class_id: Option<&'static str>,
        #[serde(rename = "@tracking_level", skip_serializing_if = "Option::is_none")]
        tracking_level: Option<&'static str>,
        #[serde(rename = "@version", skip_serializing_if = "Option::is_none")]
        version: Option<&'static str>,

        name: &'a str,
        major: i32,
        minor: i32,
    }

    impl<'a> InterfaceXml<'a> {
        fn new(iface: &'a Interface, class_id: &'static str) -> Self {
            let (cid, tl, v) = if class_id == "1" {
                (Some("1"), Some("0"), Some("0"))
            } else {
                (None, None, None)
            };

            Self {
                class_id: cid,
                tracking_level: tl,
                version: v,
                name: &iface.name,
                major: iface.major,
                minor: iface.minor,
            }
        }
    }

    struct Base64Xml<'a> {
        data: &'a [u8],
    }

    impl Serialize for Base64Xml<'_> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
            let encoded = BASE64.encode(self.data);
            serializer.serialize_str(&encoded)
        }
    }
}

impl crate::crypto::ssl::SslCipher {
    pub fn iv_len(&self) -> usize {
        self.iv_len
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn config_file_names_declare_their_formats() {
        for (name, config_type) in CONFIG_FILES {
            assert_eq!(ConfigType::from_file_name(name), Some(*config_type));
        }
        assert_eq!(ConfigType::from_file_name(".encfs3"), Some(ConfigType::V3));
        assert_eq!(ConfigType::from_file_name("a.encfs7"), Some(ConfigType::V7));
        assert_eq!(
            ConfigType::from_file_name("a.encfs7.pb"),
            Some(ConfigType::V7)
        );
        assert_eq!(ConfigType::from_file_name(".encfs4 (copy)"), None);
    }

    /// The contents decide where they can, whatever the hint says; a copy
    /// under any name loads with its original's type.
    #[test]
    fn hints_settle_only_what_the_contents_cannot() {
        let v6 = fs::read("tests/fixtures/encfs6-std.xml").unwrap();
        let v5 = fs::read("tests/fixtures/encfs142/.encfs5").unwrap();
        for hint in [None, Some(ConfigType::V5), Some(ConfigType::V6)] {
            let config = EncfsConfig::from_bytes(&v6, hint).unwrap();
            assert_eq!(config.config_type, ConfigType::V6, "{hint:?}");
            let config = EncfsConfig::from_bytes(&v5, hint).unwrap();
            assert_eq!(config.config_type, ConfigType::V5, "{hint:?}");
        }
        assert!(EncfsConfig::from_bytes(&v6, Some(ConfigType::V3)).is_err());

        let dir = tempfile::tempdir().unwrap();
        let copy = dir
            .path()
            .join(".encfs5.sync-conflict-20230709-123456-ABCDEFG");
        fs::write(&copy, &v5).unwrap();
        let config = EncfsConfig::load_with_type(&copy, Some(ConfigType::V5)).unwrap();
        assert_eq!(
            config,
            EncfsConfig::load(Path::new("tests/fixtures/encfs142/.encfs5")).unwrap()
        );
    }

    #[test]
    fn test_config_roundway() -> Result<()> {
        let fixture_path = Path::new("tests/fixtures/encfs6-std.xml");

        // 1. Load the existing fixture config
        // Note: We need to make sure we're running from the project root usually.
        // If not found, panic with a helpful message.
        if !fixture_path.exists() {
            panic!(
                "Fixture not found at {:?}. Current Dir: {:?}",
                fixture_path,
                std::env::current_dir().unwrap_or_default()
            );
        }
        let loaded_config = EncfsConfig::load(fixture_path)?;

        // Verify some fields to ensure it parsed correctly
        assert_eq!(loaded_config.creator, "EncFS 1.9.5");
        assert_eq!(loaded_config.cipher_iface.name, "ssl/aes");
        assert_eq!(loaded_config.key_size, 192);

        // 2. Save the config to a new temp file
        let dir = std::env::temp_dir();
        let saved_path = dir.join(format!("encfs_test_saved_{}.xml", std::process::id()));
        loaded_config.save(&saved_path)?;

        // 3. Load the saved config
        let reloaded_config = EncfsConfig::load(&saved_path)?;

        // 4. Compare
        assert_eq!(loaded_config, reloaded_config);

        // Cleanup
        let _ = fs::remove_file(saved_path);

        Ok(())
    }
    fn create_test_config() -> EncfsConfig {
        EncfsConfig {
            config_type: ConfigType::V6,
            creator: "test".to_string(),
            version: crate::constants::DEFAULT_CONFIG_VERSION,
            cipher_iface: Interface {
                name: "ssl/aes".to_string(),
                major: 3,
                minor: 0,
                age: 0,
            },
            name_iface: Interface {
                name: "nameio/stream".to_string(),
                major: 2,
                minor: 1,
                age: 0,
            },
            key_size: 192,
            block_size: 1024,
            key_data: vec![],
            salt: vec![],
            kdf_iterations: 1,
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Pbkdf2,
            argon2_memory_cost: None,
            argon2_time_cost: None,
            argon2_parallelism: None,
            plain_data: false,
            block_mac_bytes: 0,
            block_mac_rand_bytes: 0,
            unique_iv: true,
            external_iv_chaining: false,
            chained_name_iv: true,
            directory_iv: false,
            allow_holes: false,
            wide_file_iv: false,
            xattr_format: Default::default(),
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: 0,
            config_hash: None,
        }
    }

    #[test]
    fn test_validate_invalid_key_size() {
        let mut config = create_test_config();
        config.key_size = 190; // Not multiple of 8

        assert!(config.validate().is_err());

        config.key_size = 0;
        assert!(config.validate().is_err());

        config.key_size = -8;
        assert!(config.validate().is_err());

        config.key_size = 192;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_invalid_block_size() {
        let mut config = create_test_config();
        config.block_size = 0;
        assert!(config.validate().is_err());

        config.block_size = -1024;
        assert!(config.validate().is_err());

        config.block_size = 1024;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_block_size_too_small_for_mac() {
        let mut config = create_test_config();
        config.block_size = 8;
        config.block_mac_bytes = 8;
        // block_size (8) <= block_mac_bytes (8) is invalid
        assert!(config.validate().is_err()); // "Invalid block header sizes"

        config.block_size = 9;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_unsupported_flags() {
        let mut config = create_test_config();
        config.plain_data = true;
        assert!(config.validate().is_err());

        config.plain_data = false;
        config.block_mac_rand_bytes = 4;
        assert!(config.validate().is_err());

        config.block_mac_rand_bytes = 0;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_argon2_config_validation() {
        let mut config = create_test_config();
        config.kdf_algorithm = KdfAlgorithm::Argon2id;

        // Missing Argon2 parameters should fail
        assert!(config.validate().is_err());

        // Add valid parameters
        config.argon2_memory_cost = Some(crate::constants::DEFAULT_ARGON2_MEMORY_COST);
        config.argon2_time_cost = Some(crate::constants::DEFAULT_ARGON2_TIME_COST);
        config.argon2_parallelism = Some(crate::constants::DEFAULT_ARGON2_PARALLELISM);
        assert!(config.validate().is_ok());

        // Invalid memory cost (too small)
        config.argon2_memory_cost = Some(4);
        assert!(config.validate().is_err());
        config.argon2_memory_cost = Some(crate::constants::DEFAULT_ARGON2_MEMORY_COST);

        // Invalid time cost
        config.argon2_time_cost = Some(0);
        assert!(config.validate().is_err());
        config.argon2_time_cost = Some(crate::constants::DEFAULT_ARGON2_TIME_COST);

        // Invalid parallelism
        config.argon2_parallelism = Some(0);
        assert!(config.validate().is_err());
        config.argon2_parallelism = Some(crate::constants::DEFAULT_ARGON2_PARALLELISM);

        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_argon2_config_roundtrip() -> Result<()> {
        use crate::crypto::ssl::SslCipher;
        use std::fs;

        // Create an Argon2id config
        let mut config = create_test_config();
        config.kdf_algorithm = KdfAlgorithm::Argon2id;
        config.argon2_memory_cost = Some(32768); // 32 MiB
        config.argon2_time_cost = Some(2);
        config.argon2_parallelism = Some(2);
        config.salt = vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
        ];

        // Generate encrypted volume key
        let password = "test_password";
        let key_len = (config.key_size / 8) as usize;
        let cipher = SslCipher::new(&config.cipher_iface, config.key_size)?;
        let iv_len = cipher.iv_len();
        let user_key_len = key_len + iv_len;

        let user_key_blob = SslCipher::derive_key_argon2id(
            password,
            &config.salt,
            config.argon2_memory_cost.unwrap(),
            config.argon2_time_cost.unwrap(),
            config.argon2_parallelism.unwrap(),
            user_key_len,
        )?;

        let user_key = &user_key_blob[..key_len];
        let user_iv = &user_key_blob[key_len..];

        // Create a fake volume key
        let volume_key = vec![0u8; key_len];
        let volume_iv = vec![1u8; iv_len];
        let mut volume_blob = Vec::with_capacity(key_len + iv_len);
        volume_blob.extend_from_slice(&volume_key);
        volume_blob.extend_from_slice(&volume_iv);

        let encrypted_key = cipher.encrypt_key(&volume_blob, user_key, user_iv)?;
        config.key_data = encrypted_key;

        // Save config
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!("encfs_argon2_test_{}.xml", std::process::id()));
        config.save(&config_path)?;

        // Load config
        let loaded_config = EncfsConfig::load(&config_path)?;

        // Verify fields
        assert_eq!(loaded_config.kdf_algorithm, KdfAlgorithm::Argon2id);
        assert_eq!(loaded_config.argon2_memory_cost, Some(32768));
        assert_eq!(loaded_config.argon2_time_cost, Some(2));
        assert_eq!(loaded_config.argon2_parallelism, Some(2));

        // Verify we can decrypt with the loaded config (cipher creation should succeed)
        let _cipher2 = loaded_config.get_cipher(password)?;

        // Cleanup
        let _ = fs::remove_file(config_path);

        Ok(())
    }

    #[test]
    fn test_pbkdf2_config_backward_compatibility() -> Result<()> {
        // Load existing PBKDF2 config (should default to PBKDF2 algorithm)
        let fixture_path = Path::new("tests/fixtures/encfs6-std.xml");
        if !fixture_path.exists() {
            // Skip test if fixture not available
            return Ok(());
        }

        let config = EncfsConfig::load(fixture_path)?;

        // Should default to PBKDF2
        assert_eq!(config.kdf_algorithm, KdfAlgorithm::Pbkdf2);
        assert_eq!(config.argon2_memory_cost, None);
        assert_eq!(config.argon2_time_cost, None);
        assert_eq!(config.argon2_parallelism, None);

        Ok(())
    }

    #[test]
    fn test_v7_config_roundtrip() -> Result<()> {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!("encfs_v7_test_{}.encfs7", std::process::id()));

        // Build a V7 config (minimal Argon2 for test speed)
        let mut config = EncfsConfig {
            config_type: ConfigType::V7,
            creator: "encfs-rust-test".to_string(),
            version: crate::constants::DEFAULT_CONFIG_VERSION,
            cipher_iface: Interface {
                name: "ssl/aes".to_string(),
                major: 3,
                minor: 0,
                age: 0,
            },
            name_iface: Interface {
                name: "nameio/stream".to_string(),
                major: 2,
                minor: 1,
                age: 0,
            },
            key_size: 192,
            block_size: 1024,
            key_data: vec![],
            salt: vec![0u8; 16],
            kdf_iterations: 0,
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Argon2id,
            argon2_memory_cost: Some(256),
            argon2_time_cost: Some(1),
            argon2_parallelism: Some(1),
            plain_data: false,
            block_mac_bytes: 8,
            block_mac_rand_bytes: 0,
            unique_iv: true,
            external_iv_chaining: false,
            chained_name_iv: true,
            directory_iv: false,
            allow_holes: false,
            wide_file_iv: false,
            xattr_format: XattrFormat::EncryptedPathIv,
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: crate::constants::V7_BASE_CONFIG_VERSION,
            config_hash: None,
        };
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;

        // Volume key blob: key (24) + iv (16) for AES-192
        let key_len = (config.key_size / 8) as usize;
        let iv_len = 16;
        let mut volume_key_blob = vec![0u8; key_len + iv_len];
        getrandom::fill(&mut volume_key_blob).map_err(|e| anyhow::anyhow!("rand: {}", e))?;

        let password = "test_password";
        config.set_v7_key(password, &volume_key_blob)?;
        config.save(&config_path)?;

        let loaded = EncfsConfig::load(&config_path)?;
        assert_eq!(loaded.config_type, ConfigType::V7);
        let cipher = loaded.get_cipher(password)?;
        // Cipher should be usable (key set)
        assert_eq!(cipher.iv_len(), iv_len);

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    #[test]
    fn test_standard_v7_defaults_to_aes_gcm_siv_blocks() {
        let cfg = EncfsConfig::standard_v7();
        assert_eq!(cfg.config_type, ConfigType::V7);
        assert_eq!(cfg.key_size, 256);
        assert_eq!(cfg.block_mode(), crate::crypto::block::BlockMode::AesGcmSiv);
        assert_eq!(
            cfg.block_overhead_bytes(),
            crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES
        );
        assert!(
            cfg.wide_file_iv,
            "new V7 filesystems default to wide file IVs"
        );
        assert_eq!(cfg.header_size(), 12);
        assert!(
            cfg.directory_iv && !cfg.chained_name_iv,
            "new V7 filesystems default to per-directory name IVs"
        );
        assert_eq!(cfg.xattr_format, XattrFormat::Encrypted);
        assert_eq!(
            cfg.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
        assert_eq!(cfg.name_iface.name, "nameio/block32");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_v7_aes_gcm_siv_serializes_dedicated_cipher_message() {
        let cfg = EncfsConfig::standard_v7();
        let proto = cfg.encfs_config_to_proto_v7();

        match proto.cipher {
            Some(crate::config_proto::config::Cipher::GcmSiv(ref c)) => {
                assert_eq!(c.key_size, cfg.key_size);
                assert_eq!(c.block_size, cfg.block_size);
                assert_eq!(c.unique_iv, cfg.unique_iv);
                assert_eq!(
                    c.file_iv_width,
                    crate::config_proto::FileIvWidth::FileIvWidth96 as i32
                );
            }
            other => panic!("expected GcmSiv cipher variant, got {:?}", other),
        }
        assert_eq!(
            proto.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
    }

    #[test]
    fn test_v7_legacy_serializes_legacy_cipher_message() {
        let mut cfg = EncfsConfig::standard_v7();
        cfg.block_mac_bytes = 8;
        cfg.block_mac_rand_bytes = 0;

        let proto = cfg.encfs_config_to_proto_v7();

        match proto.cipher {
            Some(crate::config_proto::config::Cipher::Legacy(ref c)) => {
                assert_eq!(c.key_size, cfg.key_size);
                assert_eq!(c.block_size, cfg.block_size);
                assert_eq!(c.block_mac_bytes, cfg.block_mac_bytes);
                assert_eq!(c.block_mac_rand_bytes, cfg.block_mac_rand_bytes);
                assert_eq!(c.unique_iv, cfg.unique_iv);
            }
            other => panic!("expected Legacy cipher variant, got {:?}", other),
        }
    }

    #[test]
    fn test_v7_aes_gcm_siv_roundtrip() -> Result<()> {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!(
            "encfs_v7_gcm_siv_test_{}.encfs7",
            std::process::id()
        ));

        let mut config = EncfsConfig::standard_v7();
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let key_len = (config.key_size / 8) as usize;
        let iv_len = 16;
        let mut volume_key_blob = vec![0u8; key_len + iv_len];
        getrandom::fill(&mut volume_key_blob).map_err(|e| anyhow::anyhow!("rand: {}", e))?;

        let password = "test_password";
        config.set_v7_key(password, &volume_key_blob)?;
        config.save(&config_path)?;

        let loaded = EncfsConfig::load(&config_path)?;
        assert_eq!(
            loaded.block_mode(),
            crate::crypto::block::BlockMode::AesGcmSiv
        );
        assert_eq!(
            loaded.block_overhead_bytes(),
            crate::crypto::block::AES_GCM_SIV_BLOCK_TAG_BYTES
        );
        assert!(loaded.wide_file_iv);
        assert_eq!(loaded.header_size(), 12);
        assert!(loaded.directory_iv);
        assert_eq!(loaded.xattr_format, XattrFormat::Encrypted);
        assert_eq!(loaded.legacy_xattr_warning(), None);
        assert_eq!(
            loaded.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
        let _cipher = loaded.get_cipher(password)?;

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    /// A narrow (`--legacy-file-iv`-equivalent) V7/AES-GCM-SIV volume round
    /// trips with an 8-byte header and re-encodes `minimum_reader_version` as
    /// protobuf 0, byte-identical to a pre-this-ADR V7/GCM-SIV config.
    #[test]
    fn test_v7_narrow_aes_gcm_siv_roundtrip() -> Result<()> {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!(
            "encfs_v7_narrow_gcm_siv_test_{}.encfs7",
            std::process::id()
        ));

        let mut config = EncfsConfig::standard_v7();
        config.use_chained_name_iv();
        // Stream names, as V7 configs written before Base32 names used.
        config.name_iface = Interface {
            name: "nameio/stream".to_string(),
            major: 2,
            minor: 0,
            age: 0,
        };
        // And the xattr format they all named.
        config.xattr_format = XattrFormat::EncryptedPathIv;
        config.wide_file_iv = false;
        config.minimum_reader_version = crate::constants::V7_BASE_CONFIG_VERSION;
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let key_len = (config.key_size / 8) as usize;
        let iv_len = 16;
        let mut volume_key_blob = vec![0u8; key_len + iv_len];
        getrandom::fill(&mut volume_key_blob).map_err(|e| anyhow::anyhow!("rand: {}", e))?;

        let proto = config.encfs_config_to_proto_v7();
        assert_eq!(
            proto.minimum_reader_version, 0,
            "base-version configs must re-encode as protobuf 0"
        );

        let password = "test_password";
        config.set_v7_key(password, &volume_key_blob)?;
        config.save(&config_path)?;

        let loaded = EncfsConfig::load(&config_path)?;
        assert_eq!(
            loaded.block_mode(),
            crate::crypto::block::BlockMode::AesGcmSiv
        );
        assert!(!loaded.wide_file_iv);
        assert_eq!(loaded.header_size(), 8);
        assert_eq!(
            loaded.minimum_reader_version,
            crate::constants::V7_BASE_CONFIG_VERSION
        );
        let _cipher = loaded.get_cipher(password)?;

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    #[test]
    fn validate_rejects_wide_file_iv_without_unique_iv_or_gcm_siv() {
        let mut cfg = EncfsConfig::standard_v7();
        cfg.unique_iv = false;
        assert!(cfg.validate().is_err());

        let mut cfg = EncfsConfig::standard_v7();
        cfg.block_mac_bytes = 8; // forces legacy block mode
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_wide_file_iv_below_required_reader_version() {
        let mut cfg = EncfsConfig::standard_v7();
        cfg.use_chained_name_iv();
        // Stream names, as V7 configs written before Base32 names used.
        cfg.name_iface = Interface {
            name: "nameio/stream".to_string(),
            major: 2,
            minor: 0,
            age: 0,
        };
        cfg.xattr_format = XattrFormat::EncryptedPathIv;
        cfg.minimum_reader_version = crate::constants::V7_BASE_CONFIG_VERSION;
        assert!(cfg.validate().is_err());

        cfg.minimum_reader_version = crate::constants::V7_WIDE_FILE_IV_CONFIG_VERSION;
        assert!(cfg.validate().is_ok());
    }

    /// C++ `nameio/null` isn't implemented; mounting it as stream encoding
    /// would misread and corrupt names.
    #[test]
    fn validate_rejects_unsupported_name_encodings() {
        for name in ["nameio/null", ""] {
            let mut cfg = create_test_config();
            cfg.name_iface.name = name.to_string();
            assert!(cfg.validate().is_err(), "{name:?} must be refused");
        }
        for name in ["nameio/stream", "nameio/block", "nameio/block32"] {
            let mut cfg = create_test_config();
            cfg.name_iface.name = name.to_string();
            assert!(cfg.validate().is_ok(), "{name:?} must be accepted");
        }
    }

    /// A name mode this build doesn't know must be refused, not read as
    /// stream names.
    #[test]
    fn unknown_v7_name_mode_is_rejected() {
        use prost::Message;
        let mut config = EncfsConfig::standard_v7();
        config.argon2_memory_cost = Some(8);
        config.argon2_time_cost = Some(1);
        config.argon2_parallelism = Some(1);
        let mut proto = config.encfs_config_to_proto_v7();
        assert_eq!(
            proto.name_encoding.as_ref().unwrap().mode,
            crate::config_proto::NameEncodingMode::Block32 as i32
        );
        proto.name_encoding.as_mut().unwrap().mode = 99;
        let err = EncfsConfig::load_v7(&proto.encode_to_vec()).unwrap_err();
        assert!(err.to_string().contains("name encoding mode"), "{err}");
    }

    #[test]
    fn validate_gates_storage_formats() {
        for (xattr, symlink) in [
            (XattrFormat::Plaintext, SymlinkFormat::EncryptedName),
            (XattrFormat::EncryptedPathIv, SymlinkFormat::LegacyPath),
        ] {
            let mut cfg = EncfsConfig::standard_v7();
            cfg.use_chained_name_iv();
            cfg.xattr_format = xattr;
            cfg.symlink_format = symlink;
            cfg.minimum_reader_version = crate::constants::V7_WIDE_FILE_IV_CONFIG_VERSION;
            assert!(
                cfg.validate().is_err(),
                "unaware readers must be locked out"
            );
            cfg.minimum_reader_version = crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION;
            assert!(cfg.validate().is_ok());
            assert_eq!(cfg.encrypts_xattrs(), xattr != XattrFormat::Plaintext);
            assert_eq!(
                cfg.uses_legacy_symlink_targets(),
                symlink == SymlinkFormat::LegacyPath
            );

            let mut legacy = create_test_config();
            legacy.xattr_format = xattr;
            legacy.symlink_format = symlink;
            assert!(legacy.validate().is_err(), "formats are V7-only");
        }
    }

    /// The formats survive a V7 save/load and are covered by the config hash.
    #[test]
    fn storage_formats_round_trip_through_v7() -> Result<()> {
        let config_path = std::env::temp_dir().join(format!(
            "encfs_v7_storage_formats_test_{}.encfs7",
            std::process::id()
        ));
        let mut config = EncfsConfig::standard_v7();
        config.use_chained_name_iv();
        config.argon2_memory_cost = Some(8);
        config.argon2_time_cost = Some(1);
        config.argon2_parallelism = Some(1);
        config.xattr_format = XattrFormat::Plaintext;
        config.symlink_format = SymlinkFormat::LegacyPath;
        config.minimum_reader_version = crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION;
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob)?;
        config.save(&config_path)?;

        let loaded = EncfsConfig::load(&config_path)?;
        assert_eq!(loaded.xattr_format, XattrFormat::Plaintext);
        assert_eq!(loaded.symlink_format, SymlinkFormat::LegacyPath);
        assert!(!loaded.encrypts_xattrs());
        assert!(loaded.uses_legacy_symlink_targets());
        assert_eq!(
            loaded.minimum_reader_version,
            crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION
        );
        loaded.get_cipher("pass")?;

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    fn directory_iv_v7() -> EncfsConfig {
        let mut config = EncfsConfig::standard_v7();
        config.argon2_memory_cost = Some(8);
        config.argon2_time_cost = Some(1);
        config.argon2_parallelism = Some(1);
        config.chained_name_iv = false;
        config.directory_iv = true;
        // Isolates the directory IV gate from the xattr format's.
        config.xattr_format = XattrFormat::EncryptedPathIv;
        config.minimum_reader_version = config.required_v7_reader_version();
        config
    }

    #[test]
    fn validate_gates_directory_iv() {
        let config = directory_iv_v7();
        assert_eq!(
            config.minimum_reader_version,
            crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION
        );
        assert!(config.validate().is_ok());
        assert!(config.symlink_target_depends_on_path());

        let mut stale = config.clone();
        stale.minimum_reader_version = crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION;
        assert!(
            stale.validate().is_err(),
            "unaware readers must be locked out"
        );

        let mut chained = config.clone();
        chained.chained_name_iv = true;
        assert!(
            chained.validate().is_err(),
            "the two IV sources are exclusive"
        );

        let mut legacy = create_test_config();
        legacy.chained_name_iv = false;
        legacy.directory_iv = true;
        assert!(legacy.validate().is_err(), "directory IV mode is V7-only");

        // External IV chaining is independent of the name IV source.
        let mut unchained = config.clone();
        unchained.external_iv_chaining = false;
        assert!(unchained.validate().is_ok());
    }

    #[test]
    fn directory_iv_round_trips_through_v7() -> Result<()> {
        let config_path = std::env::temp_dir().join(format!(
            "encfs_v7_directory_iv_test_{}.encfs7",
            std::process::id()
        ));
        let mut config = directory_iv_v7();
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob)?;
        config.save(&config_path)?;

        let raw = EncfsConfig::load_v7_proto(&config_path)?;
        assert_eq!(
            raw.name_encoding.as_ref().map(|n| n.directory_iv),
            Some(crate::config_proto::DirectoryIvMode::Sidecar as i32)
        );
        assert_eq!(
            raw.minimum_reader_version,
            crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION
        );

        let loaded = EncfsConfig::load(&config_path)?;
        assert!(loaded.directory_iv);
        assert!(!loaded.chained_name_iv);
        assert_eq!(
            loaded.minimum_reader_version,
            crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION
        );
        loaded.get_cipher("pass")?;

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    /// A build that implements only through the storage-formats version stops
    /// at the version gate, before the hash check or the name fields.
    #[test]
    fn directory_iv_config_is_rejected_by_older_reader() -> Result<()> {
        let mut config = directory_iv_v7();
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob)?;
        let proto = config.encfs_config_to_proto_v7();

        let err = EncfsConfig::check_v7_reader_version(
            proto.minimum_reader_version,
            crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION,
        )
        .expect_err("an older reader must refuse the config");
        assert!(err.to_string().contains("reader version"), "{err}");
        assert_eq!(
            EncfsConfig::check_v7_reader_version(
                proto.minimum_reader_version,
                crate::constants::V7_CURRENT_CONFIG_VERSION
            )?,
            crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION
        );
        Ok(())
    }

    #[test]
    fn unknown_directory_iv_mode_is_rejected() {
        use prost::Message;

        let mut config = directory_iv_v7();
        getrandom::fill(&mut config.salt).unwrap();
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob).unwrap();
        let mut proto = config.encfs_config_to_proto_v7();
        proto.name_encoding.as_mut().unwrap().directory_iv = 99;
        proto.config_hash = Vec::new();

        let mut bytes = V7_MAGIC.to_vec();
        bytes.extend_from_slice(&proto.encode_to_vec());
        let err = EncfsConfig::load_v7(&bytes).expect_err("unknown mode must be rejected");
        assert!(err.to_string().contains("directory IV mode"), "{err}");
    }

    /// A V7 config ready to encode, with fast Argon2 parameters.
    fn keyed_v7(mut config: EncfsConfig) -> EncfsConfig {
        config.argon2_memory_cost = Some(8);
        config.argon2_time_cost = Some(1);
        config.argon2_parallelism = Some(1);
        getrandom::fill(&mut config.salt).unwrap();
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob).unwrap();
        config
    }

    fn v7_bytes(proto: &crate::config_proto::Config) -> Vec<u8> {
        use prost::Message;
        let mut bytes = V7_MAGIC.to_vec();
        bytes.extend_from_slice(&proto.encode_to_vec());
        bytes
    }

    /// Plaintext xattr prefixes round-trip as configurable properties, in
    /// canonical order, and need reader version 6.
    #[test]
    fn plaintext_xattr_prefixes_round_trip() -> Result<()> {
        let mut config = EncfsConfig::standard_v7();
        assert!(config.add_plaintext_xattr_prefix("user.xdg.")?);
        assert!(config.add_plaintext_xattr_prefix("security.")?);
        assert!(!config.add_plaintext_xattr_prefix("user.xdg.")?);
        assert_eq!(config.plaintext_xattr_prefixes, ["security.", "user.xdg."]);
        assert_eq!(
            config.minimum_reader_version,
            crate::constants::V7_CONFIG_PROPERTIES_CONFIG_VERSION
        );
        let config = keyed_v7(config);
        let proto = config.encfs_config_to_proto_v7();
        let kind = crate::config_proto::PropertyKind::PlaintextXattrPrefix as i32;
        assert_eq!(
            proto
                .properties
                .iter()
                .map(|p| (p.kind, p.value.as_str()))
                .collect::<Vec<_>>(),
            [(kind, "security."), (kind, "user.xdg.")]
        );

        let loaded = EncfsConfig::load_v7(&v7_bytes(&proto))?;
        assert_eq!(
            loaded.plaintext_xattr_prefixes,
            config.plaintext_xattr_prefixes
        );
        assert_eq!(
            loaded.minimum_reader_version,
            crate::constants::V7_CONFIG_PROPERTIES_CONFIG_VERSION
        );
        assert_eq!(loaded.encfs_config_to_proto_v7(), proto);
        loaded.get_cipher("pass")?;

        // Readers from before the property list must refuse the config
        // rather than encrypt what it says to leave alone.
        assert!(
            EncfsConfig::check_v7_reader_version(
                proto.minimum_reader_version,
                crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION,
            )
            .is_err()
        );
        let mut stale = loaded.clone();
        stale.minimum_reader_version = crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION;
        assert!(stale.validate().is_err());
        Ok(())
    }

    /// Configs without properties keep the reader version they had before
    /// the property list existed.
    #[test]
    fn configs_without_properties_are_unchanged() {
        let config = keyed_v7(EncfsConfig::standard_v7());
        let proto = config.encfs_config_to_proto_v7();
        assert!(proto.properties.is_empty());
        assert_eq!(
            proto.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
        // proto3 omits an empty repeated field, so nothing is added to the
        // encoding or the hash: field 9's tag never appears.
        use prost::Message;
        let decoded =
            crate::config_proto::Config::decode(proto.encode_to_vec().as_slice()).expect("decodes");
        assert!(decoded.properties.is_empty());
        assert_eq!(decoded, proto);
    }

    /// Unknown property kinds are refused, as unknown formats are.
    #[test]
    fn unknown_config_property_kinds_are_rejected() {
        for kind in [0, 99] {
            let mut proto = keyed_v7(EncfsConfig::standard_v7()).encfs_config_to_proto_v7();
            proto.properties.push(crate::config_proto::ConfigProperty {
                kind,
                value: "user.x.".to_string(),
            });
            proto.minimum_reader_version = crate::constants::V7_CONFIG_PROPERTIES_CONFIG_VERSION;
            proto.config_hash.clear();
            let err = EncfsConfig::load_v7(&v7_bytes(&proto)).expect_err("must be rejected");
            assert!(err.to_string().contains("property kind"), "{err}");
        }
    }

    #[test]
    fn plaintext_xattr_prefixes_are_validated() {
        let mut config = EncfsConfig::standard_v7();
        for bad in ["", "user.encfs.", "user.encfs.x", "user.\0"] {
            assert!(config.add_plaintext_xattr_prefix(bad).is_err(), "{bad:?}");
        }
        assert!(config.plaintext_xattr_prefixes.is_empty());

        // Prefixes that cover encfs's own namespace are allowed, but never
        // match the names stored there.
        config.add_plaintext_xattr_prefix("user.").unwrap();
        assert!(config.is_plaintext_xattr(b"user.xdg.origin.url"));
        assert!(!config.is_plaintext_xattr(b"user.encfs.foo"));
        assert!(!config.is_plaintext_xattr(crate::xattr_name::IV_SEED_NAME.as_bytes()));
        assert!(!config.is_plaintext_xattr(b"security.selinux"));
        assert!(config.validate().is_ok());

        // Only V7 volumes that encrypt attributes can have them.
        for format in [XattrFormat::Plaintext, XattrFormat::EncryptedPathIv] {
            let mut other = config.clone();
            other.xattr_format = format;
            assert!(other.validate().is_err(), "{format:?}");
            other.plaintext_xattr_prefixes.clear();
            assert!(other.add_plaintext_xattr_prefix("user.").is_err());
        }
        let mut legacy = config.clone();
        legacy.config_type = ConfigType::V6;
        assert!(legacy.validate().is_err());
    }

    /// Removing the last prefix drops the reader version back, and changing
    /// the list re-wraps the volume key under the new config hash.
    #[test]
    fn changing_prefixes_rewraps_the_key() -> Result<()> {
        let mut config = keyed_v7(EncfsConfig::standard_v7());
        let volume_key = config.v7_volume_key("pass")?;
        config.add_plaintext_xattr_prefix("user.xdg.")?;
        assert!(
            EncfsConfig::load_v7(&v7_bytes(&config.encfs_config_to_proto_v7())).is_err(),
            "the stored hash no longer matches until the key is re-wrapped"
        );
        config.set_v7_key("pass", &volume_key)?;
        let loaded = EncfsConfig::load_v7(&v7_bytes(&config.encfs_config_to_proto_v7()))?;
        loaded.get_cipher("pass")?;

        let mut config = loaded;
        let volume_key = config.v7_volume_key("pass")?;
        assert!(!config.remove_plaintext_xattr_prefix("user.other."));
        assert!(config.remove_plaintext_xattr_prefix("user.xdg."));
        assert_eq!(
            config.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
        config.set_v7_key("pass", &volume_key)?;
        let loaded = EncfsConfig::load_v7(&v7_bytes(&config.encfs_config_to_proto_v7()))?;
        assert!(loaded.plaintext_xattr_prefixes.is_empty());
        loaded.get_cipher("pass")?;
        Ok(())
    }

    /// New volumes store the per-inode format, which readers that predate
    /// it must refuse rather than read attributes with path IVs.
    #[test]
    fn inode_xattr_format_is_gated() -> Result<()> {
        let config = keyed_v7(EncfsConfig::standard_v7());
        let proto = config.encfs_config_to_proto_v7();
        assert_eq!(
            proto.feature_flags.as_ref().unwrap().xattr_format,
            crate::config_proto::XattrFormat::EncryptedInodeIv as i32
        );
        assert_eq!(
            proto.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
        assert!(
            EncfsConfig::check_v7_reader_version(
                proto.minimum_reader_version,
                crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION,
            )
            .is_err()
        );

        let loaded = EncfsConfig::load_v7(&v7_bytes(&proto))?;
        assert_eq!(loaded.xattr_format, XattrFormat::Encrypted);
        assert!(loaded.encrypts_xattrs());
        assert_eq!(loaded.legacy_xattr_warning(), None);

        let mut stale = loaded.clone();
        stale.minimum_reader_version = crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION;
        assert!(
            stale.validate().is_err(),
            "unaware readers must be locked out"
        );

        // Even with the other new features off.
        let mut chained = EncfsConfig::standard_v7();
        chained.use_chained_name_iv();
        chained.wide_file_iv = false;
        assert_eq!(
            chained.minimum_reader_version,
            crate::constants::V7_INODE_XATTR_IV_CONFIG_VERSION
        );
        Ok(())
    }

    /// Configs naming the retired path-IV format, at every reader version
    /// they were written with, still load: with a warning, served with the
    /// per-inode format, and re-saved unchanged.
    #[test]
    fn path_iv_xattr_configs_load_with_a_warning() -> Result<()> {
        let mut base = EncfsConfig::standard_v7();
        base.use_chained_name_iv();
        base.name_iface.name = "nameio/stream".to_string();
        base.name_iface.major = 2;
        base.wide_file_iv = false;
        base.xattr_format = XattrFormat::EncryptedPathIv;

        let mut wide = base.clone();
        wide.wide_file_iv = true;
        let mut formats = wide.clone();
        formats.symlink_format = SymlinkFormat::LegacyPath;
        let mut directory = directory_iv_v7();
        directory.xattr_format = XattrFormat::EncryptedPathIv;

        for (mut config, version) in [
            (base, crate::constants::V7_BASE_CONFIG_VERSION),
            (wide, crate::constants::V7_WIDE_FILE_IV_CONFIG_VERSION),
            (formats, crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION),
            (directory, crate::constants::V7_DIRECTORY_IV_CONFIG_VERSION),
        ] {
            config.minimum_reader_version = config.required_v7_reader_version();
            assert_eq!(config.minimum_reader_version, version);
            let proto = keyed_v7(config).encfs_config_to_proto_v7();
            assert_eq!(
                proto.feature_flags.as_ref().unwrap().xattr_format,
                0,
                "re-saves keep the wire zero value"
            );

            let loaded = EncfsConfig::load_v7(&v7_bytes(&proto))?;
            assert_eq!(loaded.xattr_format, XattrFormat::EncryptedPathIv);
            assert_eq!(loaded.minimum_reader_version, version);
            assert!(!loaded.xattrs_available());
            assert!(loaded.legacy_xattr_warning().is_some());
            assert_eq!(loaded.encfs_config_to_proto_v7(), proto);
        }
        Ok(())
    }

    /// Configs from before the feature flags existed named the path-IV
    /// format implicitly.
    #[test]
    fn config_without_feature_flags_names_path_iv_xattrs() -> Result<()> {
        let mut config = EncfsConfig::standard_v7();
        config.use_chained_name_iv();
        config.name_iface.name = "nameio/stream".to_string();
        config.name_iface.major = 2;
        config.wide_file_iv = false;
        config.xattr_format = XattrFormat::EncryptedPathIv;
        config.minimum_reader_version = config.required_v7_reader_version();
        let mut proto = keyed_v7(config).encfs_config_to_proto_v7();
        proto.feature_flags = None;
        proto.config_hash = Vec::new();

        let loaded = EncfsConfig::load_v7(&v7_bytes(&proto))?;
        assert_eq!(loaded.xattr_format, XattrFormat::EncryptedPathIv);
        assert!(loaded.legacy_xattr_warning().is_some());
        Ok(())
    }

    #[test]
    fn only_path_iv_xattr_configs_warn() {
        let mut plaintext = EncfsConfig::standard_v7();
        plaintext.xattr_format = XattrFormat::Plaintext;
        assert_eq!(plaintext.legacy_xattr_warning(), None);
        assert_eq!(EncfsConfig::standard_v7().legacy_xattr_warning(), None);
        let mut legacy = create_test_config();
        legacy.xattr_format = XattrFormat::EncryptedPathIv;
        assert_eq!(legacy.legacy_xattr_warning(), None);

        let mut old = EncfsConfig::standard_v7();
        old.xattr_format = XattrFormat::EncryptedPathIv;
        let warning = old.legacy_xattr_warning().unwrap();
        assert!(warning.contains("xtended attributes"), "{warning}");
    }

    /// Without directory IV mode the new field stays off the wire, so a
    /// config written by this build encodes and hashes exactly as before.
    #[test]
    fn config_without_directory_iv_re_encodes_identically() -> Result<()> {
        use prost::Message;

        let mut config = EncfsConfig::standard_v7();
        config.use_chained_name_iv();
        config.argon2_memory_cost = Some(8);
        config.argon2_time_cost = Some(1);
        config.argon2_parallelism = Some(1);
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob)?;
        let proto = config.encfs_config_to_proto_v7();
        let bytes = proto.encode_to_vec();

        let name_encoding = proto.name_encoding.as_ref().unwrap();
        assert_eq!(name_encoding.directory_iv, 0);
        // Field 4 of NameEncoding would be tag byte 0x20.
        assert!(!name_encoding.encode_to_vec().contains(&0x20));

        let mut file = V7_MAGIC.to_vec();
        file.extend_from_slice(&bytes);
        let loaded = EncfsConfig::load_v7(&file)?;
        assert!(!loaded.directory_iv);
        let reencoded = loaded.encfs_config_to_proto_v7();
        assert_eq!(reencoded.encode_to_vec(), bytes);
        assert_eq!(
            EncfsConfig::v7_config_hash_from_proto(&reencoded),
            config.config_hash.clone().unwrap()
        );
        Ok(())
    }

    #[test]
    fn validate_rejects_minimum_reader_version_above_current() {
        let mut cfg = EncfsConfig::standard_v7();
        cfg.minimum_reader_version = crate::constants::V7_CURRENT_CONFIG_VERSION + 1;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn absent_minimum_reader_version_loads_as_base_version() -> Result<()> {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!(
            "encfs_v7_base_version_test_{}.encfs7",
            std::process::id()
        ));

        let mut config = EncfsConfig::standard_v7();
        config.use_chained_name_iv();
        // Stream names, as V7 configs written before Base32 names used.
        config.name_iface = Interface {
            name: "nameio/stream".to_string(),
            major: 2,
            minor: 0,
            age: 0,
        };
        // And the xattr format they all named.
        config.xattr_format = XattrFormat::EncryptedPathIv;
        config.wide_file_iv = false;
        config.minimum_reader_version = crate::constants::V7_BASE_CONFIG_VERSION;
        config.block_mac_bytes = 8; // legacy block mode, matching most pre-ADR V7 configs
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob)?;
        config.save(&config_path)?;

        let loaded = EncfsConfig::load(&config_path)?;
        assert_eq!(
            loaded.minimum_reader_version,
            crate::constants::V7_BASE_CONFIG_VERSION
        );

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    /// Regression test for `encfsctl passwd --upgrade`'s V6/V4/V5 -> V7
    /// in-place upgrade: it mutates an existing config's `config_type` to
    /// `V7` rather than building a fresh `standard_v7()`, so it is not
    /// caught by a struct-literal audit. It must also set `wide_file_iv =
    /// false` and `minimum_reader_version = V7_BASE_CONFIG_VERSION`
    /// alongside the type flip, or the subsequent `set_v7_key()` (which now
    /// calls `validate()`) fails.
    #[test]
    fn v6_to_v7_upgrade_mutation_produces_a_valid_config() -> Result<()> {
        let mut config = create_test_config(); // V6, minimum_reader_version: 0

        // Mirror `cmd_passwd`'s `upgrading_to_v7` mutation exactly.
        config.config_type = ConfigType::V7;
        config.config_hash = None;
        config.wide_file_iv = false;
        config.xattr_format = XattrFormat::Plaintext;
        config.symlink_format = SymlinkFormat::LegacyPath;
        config.minimum_reader_version = crate::constants::V7_STORAGE_FORMATS_CONFIG_VERSION;

        config.argon2_memory_cost = Some(8);
        config.argon2_time_cost = Some(1);
        config.argon2_parallelism = Some(1);
        config.salt = vec![0u8; crate::constants::DEFAULT_SALT_SIZE];
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;

        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("newpass", &volume_key_blob)?;
        assert!(config.validate().is_ok());
        Ok(())
    }

    /// Documents *why* the mutation above must set `minimum_reader_version`:
    /// flipping only `config_type` (the pre-fix behavior) leaves it at 0,
    /// which fails `validate()` because V7 requires at least
    /// `V7_BASE_CONFIG_VERSION`.
    #[test]
    fn config_type_flip_alone_is_not_a_valid_v7_upgrade() {
        let mut cfg = create_test_config();
        cfg.config_type = ConfigType::V7;
        assert!(cfg.validate().is_err());
    }

    /// Simulates a pre-this-ADR V7 decoder/schema: a `Config` message that
    /// only knows field numbers 1-7 (everything up to and including
    /// `config_hash`), with neither `file_iv_width` (field 4 of
    /// `AesGcmSivBlockCipher`) nor the top-level `minimum_reader_version`
    /// (field 8). prost drops unknown fields on decode, so re-encoding and
    /// re-hashing this reduced message reproduces exactly what a released
    /// pre-change reader would compute — and it must NOT match the hash a
    /// wide config was saved with. This is the fail-closed compatibility
    /// boundary the ADR requires: old readers reject new volumes via config
    /// hash mismatch rather than silently misreading them.
    #[test]
    fn frozen_pre_change_schema_rejects_wide_config_via_hash_mismatch() {
        use prost::Message;
        use sha2::{Digest, Sha256};

        mod old_schema {
            use prost::Message;

            #[derive(Clone, PartialEq, Message)]
            pub struct Config {
                #[prost(bytes = "vec", tag = "1")]
                pub encrypted_key: Vec<u8>,
                #[prost(message, optional, tag = "2")]
                pub argon2: Option<Argon2Kdf>,
                #[prost(message, optional, tag = "3")]
                pub legacy: Option<BasicBlockCipher>,
                #[prost(message, optional, tag = "4")]
                pub name_encoding: Option<NameEncoding>,
                #[prost(message, optional, tag = "5")]
                pub feature_flags: Option<FeatureFlags>,
                #[prost(bytes = "vec", tag = "6")]
                pub config_hash: Vec<u8>,
                #[prost(message, optional, tag = "7")]
                pub gcm_siv: Option<AesGcmSivBlockCipherNoWideIv>,
            }

            #[derive(Clone, PartialEq, Message)]
            pub struct Argon2Kdf {
                #[prost(bytes = "vec", tag = "1")]
                pub salt: Vec<u8>,
                #[prost(uint32, tag = "2")]
                pub memory_cost_kib: u32,
                #[prost(uint32, tag = "3")]
                pub time_cost: u32,
                #[prost(uint32, tag = "4")]
                pub parallelism: u32,
            }

            #[derive(Clone, PartialEq, Message)]
            pub struct BasicBlockCipher {
                #[prost(enumeration = "i32", tag = "1")]
                pub algorithm: i32,
                #[prost(int32, tag = "2")]
                pub key_size: i32,
                #[prost(int32, tag = "3")]
                pub block_size: i32,
                #[prost(int32, tag = "4")]
                pub block_mac_bytes: i32,
                #[prost(int32, tag = "5")]
                pub block_mac_rand_bytes: i32,
                #[prost(bool, tag = "6")]
                pub unique_iv: bool,
            }

            #[derive(Clone, PartialEq, Message)]
            pub struct AesGcmSivBlockCipherNoWideIv {
                #[prost(int32, tag = "1")]
                pub key_size: i32,
                #[prost(int32, tag = "2")]
                pub block_size: i32,
                #[prost(bool, tag = "3")]
                pub unique_iv: bool,
                // No field 4 (file_iv_width): this schema predates the ADR.
            }

            #[derive(Clone, PartialEq, Message)]
            pub struct NameEncoding {
                #[prost(enumeration = "i32", tag = "1")]
                pub mode: i32,
                #[prost(bool, tag = "2")]
                pub chained_name_iv: bool,
                #[prost(bool, tag = "3")]
                pub external_iv_chaining: bool,
            }

            #[derive(Clone, PartialEq, Message)]
            pub struct FeatureFlags {
                #[prost(bool, tag = "1")]
                pub allow_holes: bool,
            }
        }

        let mut config = EncfsConfig::standard_v7();
        getrandom::fill(&mut config.salt).unwrap();
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob).unwrap();

        let new_proto = config.encfs_config_to_proto_v7();
        let new_bytes = new_proto.encode_to_vec();

        // Decode with the reduced pre-ADR schema: fields 4 (file_iv_width,
        // inside AesGcmSivBlockCipher) and 8 (minimum_reader_version) are
        // unknown to it and get dropped by prost during decode.
        let old_view = old_schema::Config::decode(new_bytes.as_slice())
            .expect("old schema can still decode the shared prefix");

        // Recompute the hash exactly as a pre-ADR reader would: over its own
        // (smaller) struct, with encrypted_key/config_hash cleared.
        let mut old_for_hash = old_view.clone();
        old_for_hash.encrypted_key = Vec::new();
        old_for_hash.config_hash = Vec::new();
        let old_recomputed_hash = Sha256::digest(old_for_hash.encode_to_vec()).to_vec();

        assert_ne!(
            old_recomputed_hash, new_proto.config_hash,
            "a pre-change reader must recompute a different config hash for a wide config, \
             causing it to fail closed rather than accept it as an 8-byte-header volume"
        );
    }

    /// A build that implements only through `V7_CURRENT_CONFIG_VERSION`
    /// rejects a synthetic future config declaring a higher minimum reader
    /// version, via the dedicated version error, even though the unknown
    /// fields decode cleanly (prost silently drops fields it doesn't know).
    #[test]
    fn rejects_future_minimum_reader_version_before_hash_check() {
        use prost::Message;

        let mut config = EncfsConfig::standard_v7();
        getrandom::fill(&mut config.salt).unwrap();
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob).unwrap();

        let mut proto = config.encfs_config_to_proto_v7();
        proto.minimum_reader_version = crate::constants::V7_CURRENT_CONFIG_VERSION + 1;
        // A real future reader would also fold this field into the hash;
        // recompute so the failure we observe is specifically the version
        // gate, not an incidental hash mismatch.
        proto.config_hash = Vec::new();
        proto.encrypted_key = volume_key_blob.clone();
        let recomputed = EncfsConfig::v7_config_hash_from_proto(&proto);
        proto.config_hash = recomputed;
        proto.encrypted_key = config.key_data.clone();

        let mut bytes = V7_MAGIC.to_vec();
        bytes.extend_from_slice(&proto.encode_to_vec());

        let err = EncfsConfig::load_v7(&bytes).expect_err("future version must be rejected");
        assert!(
            err.to_string().contains("reader version"),
            "error should be the dedicated version error, got: {err}"
        );
    }

    #[test]
    fn test_v7_config_tampered_fails() -> Result<()> {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!(
            "encfs_v7_tamper_test_{}.encfs7",
            std::process::id()
        ));

        let mut config = EncfsConfig {
            config_type: ConfigType::V7,
            creator: "test".to_string(),
            version: crate::constants::DEFAULT_CONFIG_VERSION,
            cipher_iface: Interface {
                name: "ssl/aes".to_string(),
                major: 3,
                minor: 0,
                age: 0,
            },
            name_iface: Interface {
                name: "nameio/stream".to_string(),
                major: 2,
                minor: 1,
                age: 0,
            },
            key_size: 192,
            block_size: 1024,
            key_data: vec![],
            salt: vec![0u8; 16],
            kdf_iterations: 0,
            desired_kdf_duration: 0,
            kdf_algorithm: KdfAlgorithm::Argon2id,
            argon2_memory_cost: Some(256),
            argon2_time_cost: Some(1),
            argon2_parallelism: Some(1),
            plain_data: false,
            block_mac_bytes: 8,
            block_mac_rand_bytes: 0,
            unique_iv: true,
            external_iv_chaining: false,
            chained_name_iv: true,
            directory_iv: false,
            allow_holes: false,
            wide_file_iv: false,
            xattr_format: XattrFormat::EncryptedPathIv,
            symlink_format: Default::default(),
            plaintext_xattr_prefixes: Vec::new(),
            minimum_reader_version: crate::constants::V7_BASE_CONFIG_VERSION,
            config_hash: None,
        };
        getrandom::fill(&mut config.salt).map_err(|e| anyhow::anyhow!("rand: {}", e))?;
        let volume_key_blob = vec![0u8; (config.key_size / 8) as usize + 16];
        config.set_v7_key("pass", &volume_key_blob)?;
        config.save(&config_path)?;

        // Tamper: flip a byte in the file. This may corrupt protobuf (load fails) or change
        // the config hash (get_cipher AEAD verification fails). Either outcome is acceptable.
        let mut bytes = std::fs::read(&config_path)?;
        let idx = bytes.len().saturating_sub(10);
        bytes[idx] = bytes[idx].wrapping_add(1);
        std::fs::write(&config_path, &bytes)?;

        match EncfsConfig::load(&config_path) {
            Ok(loaded) => {
                let res = loaded.get_cipher("pass");
                assert!(
                    res.is_err(),
                    "get_cipher should fail on tampered config (AEAD verification)"
                );
            }
            Err(_) => {
                // Tampering corrupted protobuf; load failed. Tampering detected.
            }
        }

        let _ = std::fs::remove_file(config_path);
        Ok(())
    }

    /// Golden version x KDF matrix for the `get_cipher` seam (rec #3).
    ///
    /// For each (config version, KDF) combination, wrap a KNOWN volume key and
    /// assert that `get_cipher` recovers exactly that key — proven by checking
    /// the derived cipher encrypts a fixed block byte-identically to a reference
    /// cipher keyed directly with the known volume key. Any drift in the version
    /// dispatch (wrong KDF, wrong key-wrap, wrong AAD) changes the recovered key
    /// and fails here.
    ///
    /// The iteration-less legacy BytesToKey path (PBKDF2 kdfIterations==0) has no
    /// fresh-wrap primitive and is instead locked by the real fixtures in
    /// tests/legacy.rs.
    #[test]
    fn get_cipher_version_kdf_matrix() -> Result<()> {
        use crate::crypto::ssl::SslCipher;

        const PASSWORD: &str = "matrix_password";
        let salt: Vec<u8> = (1..=20u8).collect();

        // Assert get_cipher(config) yields a cipher equivalent to one keyed
        // directly with `known_volume_key`.
        fn assert_recovers_key(config: &EncfsConfig, known_volume_key: &[u8], label: &str) {
            let derived = config
                .get_cipher(PASSWORD)
                .unwrap_or_else(|e| panic!("{}: get_cipher failed: {}", label, e));

            let key_len = (config.key_size / 8) as usize;
            let mut reference =
                SslCipher::new(&config.cipher_iface, config.key_size).expect("reference cipher");
            let iv_len = reference.iv_len();
            assert!(
                known_volume_key.len() >= key_len + iv_len,
                "{}: volume key too short",
                label
            );
            reference.set_key(
                &known_volume_key[..key_len],
                &known_volume_key[key_len..key_len + iv_len],
            );

            let mut a: Vec<u8> = (0..16u8).collect();
            let mut b = a.clone();
            derived
                .encrypt_block_inplace(&mut a, 3, 0x1122334455667788, 16)
                .expect("derived encrypt");
            reference
                .encrypt_block_inplace(&mut b, 3, 0x1122334455667788, 16)
                .expect("reference encrypt");
            assert_eq!(a, b, "{}: get_cipher derived a different volume key", label);
        }

        // Wrap a known volume key for a legacy (V4/V5/V6) config using the
        // standard EncFS key-wrap, matching the user key the configured KDF yields.
        fn wrap_legacy(config: &mut EncfsConfig, known_volume_key: &[u8]) {
            let key_len = (config.key_size / 8) as usize;
            let cipher = SslCipher::new(&config.cipher_iface, config.key_size).unwrap();
            let iv_len = cipher.iv_len();
            let user_key_blob = match config.kdf_algorithm {
                KdfAlgorithm::Pbkdf2 => SslCipher::derive_key(
                    PASSWORD,
                    &config.salt,
                    config.kdf_iterations,
                    key_len + iv_len,
                )
                .unwrap(),
                KdfAlgorithm::Argon2id => SslCipher::derive_key_argon2id(
                    PASSWORD,
                    &config.salt,
                    config.argon2_memory_cost.unwrap(),
                    config.argon2_time_cost.unwrap(),
                    config.argon2_parallelism.unwrap(),
                    key_len + iv_len,
                )
                .unwrap(),
            };
            let user_key = &user_key_blob[..key_len];
            let user_iv = &user_key_blob[key_len..];
            config.key_data = cipher
                .encrypt_key(known_volume_key, user_key, user_iv)
                .unwrap();
        }

        // --- V6 + PBKDF2 (iterations > 0) ---
        {
            let mut config = create_test_config();
            config.config_type = ConfigType::V6;
            config.salt = salt.clone();
            let vk_len = (config.key_size / 8) as usize + 16;
            let known_volume_key: Vec<u8> =
                (0..vk_len).map(|i| (i as u8).wrapping_mul(0x07)).collect();
            wrap_legacy(&mut config, &known_volume_key);
            assert_recovers_key(&config, &known_volume_key, "V6/pbkdf2");
        }

        // --- V6 + Argon2id ---
        {
            let mut config = create_test_config();
            config.config_type = ConfigType::V6;
            config.salt = salt.clone();
            config.kdf_algorithm = KdfAlgorithm::Argon2id;
            config.argon2_memory_cost = Some(32768);
            config.argon2_time_cost = Some(2);
            config.argon2_parallelism = Some(1);
            let vk_len = (config.key_size / 8) as usize + 16;
            let known_volume_key: Vec<u8> =
                (0..vk_len).map(|i| (i as u8).wrapping_mul(0x0b)).collect();
            wrap_legacy(&mut config, &known_volume_key);
            assert_recovers_key(&config, &known_volume_key, "V6/argon2id");
        }

        // --- V7 + Argon2id + AEAD key wrap ---
        {
            let mut config = EncfsConfig::standard_v7();
            config.salt = salt.clone();
            let vk_len = (config.key_size / 8) as usize + 16;
            let known_volume_key: Vec<u8> =
                (0..vk_len).map(|i| (i as u8).wrapping_mul(0x0d)).collect();
            config.set_v7_key(PASSWORD, &known_volume_key)?;
            assert_recovers_key(&config, &known_volume_key, "V7/argon2id-aead");
        }

        Ok(())
    }

    /// Files without a header use their path IV only on V7 volumes with
    /// external IV chaining. V4-V6 ones use IV 0, as C++ EncFS does, and so
    /// don't depend on their path; headers there still do.
    #[test]
    fn headerless_file_iv_follows_the_format() {
        use crate::crypto::file_iv::FileIv;
        const PATH_IV: u64 = 0x1234_5678_9abc_def0;
        let mut v7 = EncfsConfig::standard_v7();
        v7.use_chained_name_iv();
        v7.unique_iv = false;
        v7.wide_file_iv = false;
        assert!(v7.external_iv_chaining);
        assert_eq!(v7.headerless_file_iv(PATH_IV), FileIv::from_u64(PATH_IV));
        assert!(v7.file_contents_depend_on_path());
        v7.external_iv_chaining = false;
        assert_eq!(v7.headerless_file_iv(PATH_IV), FileIv::from_u64(0));
        assert!(!v7.file_contents_depend_on_path());

        let mut v6 = EncfsConfig::test_default();
        v6.chained_name_iv = true;
        v6.external_iv_chaining = true;
        v6.unique_iv = false;
        assert_eq!(v6.headerless_file_iv(PATH_IV), FileIv::from_u64(0));
        assert!(!v6.file_contents_depend_on_path());
        v6.unique_iv = true;
        assert!(v6.file_contents_depend_on_path());
    }

    /// `{:#}` prints a file IV error's cause once, through its source.
    #[test]
    fn file_iv_errors_print_their_cause_once() {
        let e = anyhow::Error::new(FileIvError::Io(std::io::Error::from_raw_os_error(
            libc::EACCES,
        )));
        let printed = format!("{e:#}");
        assert!(
            printed.starts_with("reading the file header: "),
            "{printed}"
        );
        assert_eq!(printed.matches("denied").count(), 1, "{printed}");

        let e = anyhow::Error::new(FileIvError::Header(
            anyhow::anyhow!("bad checksum").context("checking"),
        ));
        assert_eq!(
            format!("{e:#}"),
            "decrypting the file header: checking: bad checksum"
        );
    }
}
