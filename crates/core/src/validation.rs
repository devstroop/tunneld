//! Input validation helpers for tunneld core.

pub use tunneld_proto::validation::*;

use tunneld_proto::ProtoError;

pub fn validate_hostname(host: &str) -> Result<(), ProtoError> {
    tunneld_proto::validation::validate_hostname(host)
}

pub fn validate_path(path: &str) -> Result<(), ProtoError> {
    tunneld_proto::validation::validate_path(path)
}

pub fn validate_frame_size(size: usize) -> Result<(), ProtoError> {
    tunneld_proto::validation::validate_frame_size(size)
}
