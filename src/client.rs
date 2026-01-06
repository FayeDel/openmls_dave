use crate::error::{DaveError, DaveResult};
use openmls::prelude::{*, config::CryptoConfig};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use pyo3::prelude::*;
use std::sync::Arc;

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

#[pyclass]
#[derive(Clone)]
pub struct MlsClient {
    pub(crate) identity: Vec<u8>,
    pub(crate) credential_with_key: CredentialWithKey,
    pub(crate) signature_keys: SignatureKeyPair,
    pub(crate) crypto: Arc<OpenMlsRustCrypto>,
}

#[pymethods]
impl MlsClient {
    #[new]
    #[pyo3(signature = (identity))]
    pub fn new(identity: Vec<u8>) -> PyResult<Self> {
        Self::create(identity).map_err(Into::into)
    }

    #[staticmethod]
    #[pyo3(signature = (identity_str))]
    pub fn from_string(identity_str: &str) -> PyResult<Self> {
        Self::create(identity_str.as_bytes().to_vec()).map_err(Into::into)
    }

    #[getter]
    pub fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }

    #[getter]
    pub fn identity_str(&self) -> PyResult<String> {
        String::from_utf8(self.identity.clone())
            .map_err(|e| DaveError::Serialization(e.to_string()).into())
    }

    #[getter]
    pub fn public_key(&self) -> Vec<u8> {
        self.signature_keys.public().to_vec()
    }

    pub fn generate_key_package(&self) -> PyResult<Vec<u8>> {
        self.create_key_package().map_err(Into::into)
    }

    pub fn generate_key_packages(&self, count: usize) -> PyResult<Vec<Vec<u8>>> {
        (0..count)
            .map(|_| self.create_key_package())
            .collect::<DaveResult<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn __repr__(&self) -> String {
        format!(
            "MlsClient(identity={:?})",
            String::from_utf8_lossy(&self.identity)
        )
    }
}

impl MlsClient {
    pub(crate) fn create(identity: Vec<u8>) -> DaveResult<Self> {
        let crypto = Arc::new(OpenMlsRustCrypto::default());

        let signature_keys = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
            .map_err(|e| DaveError::Crypto(format!("{:?}", e)))?;

        signature_keys
            .store(crypto.key_store())
            .map_err(|e| DaveError::Crypto(format!("{:?}", e)))?;

        // Create credential using the correct API from docs
        let credential = Credential::new(identity.clone(), CredentialType::Basic)
            .map_err(|e| DaveError::Mls(format!("{:?}", e)))?;

        let credential_with_key = CredentialWithKey {
            credential,
            signature_key: signature_keys.public().into(),
        };

        Ok(MlsClient {
            identity,
            credential_with_key,
            signature_keys,
            crypto,
        })
    }

    pub(crate) fn create_key_package(&self) -> DaveResult<Vec<u8>> {
        let key_package = KeyPackage::builder()
            .build(
                CryptoConfig {
                    ciphersuite: CIPHERSUITE,
                    version: ProtocolVersion::default(),
                },
                self.crypto.as_ref(),
                &self.signature_keys,
                self.credential_with_key.clone(),
            )
            .map_err(|e| DaveError::Mls(format!("{:?}", e)))?;

        key_package
            .tls_serialize_detached()
            .map_err(|e| DaveError::Serialization(format!("{:?}", e)))
    }

    pub(crate) fn get_crypto(&self) -> &OpenMlsRustCrypto {
        self.crypto.as_ref()
    }

    pub(crate) fn get_signer(&self) -> &SignatureKeyPair {
        &self.signature_keys
    }
}

/// Deserialize a KeyPackage from bytes
pub fn deserialize_key_package(data: &[u8]) -> DaveResult<KeyPackageIn> {
    KeyPackageIn::tls_deserialize_exact(data)
        .map_err(|e| DaveError::Serialization(format!("{:?}", e)))
}