//! The registered device over time, rather than as written to disk.
//!
//! [`Identity`] is the file. This is what happens to it: loaded once, reused while the endpoint
//! accepts it, replaced when it stops. Without the last part, a device Cloudflare has invalidated
//! leaves the core presenting rejected credentials indefinitely, failing identically every few
//! seconds with nothing able to notice that the thing being retried cannot succeed.
//!
//! Replacement is deliberately narrow. Registering creates a real device on Cloudflare's side, so a
//! hunch leaves abandoned ones behind and a flapping link would leave one per flap. It happens on
//! one unambiguous signal — the endpoint refusing the request, not the network failing to carry
//! it — and no more often than [`MIN_INTERVAL`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use super::api::{ApiError, register};
use super::identity::{Identity, IdentityError};

/// The least time between one registration and the next.
///
/// A refusal that comes back inside this window is not a second invalidated device: it is the same
/// one, or something that is not about the device at all. Registering again would produce another
/// abandoned device and answer nothing.
pub const MIN_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug, thiserror::Error)]
/// Why this machine has no usable device to open a tunnel with.
pub enum EnrolmentError {
    #[error("{0}")]
    Identity(#[from] IdentityError),
    #[error("registering a device: {0}")]
    Register(#[from] ApiError),
}

/// Why a fresh registration was not attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// One happened recently enough that this refusal is probably about the same thing.
    TooSoon,
    /// Identity is managed externally (multi-plus / custom MASQUE lease); host must refresh it.
    ExternalRefreshRequired,
}

/// The device this core presents, and the file it is kept in.
#[derive(Debug)]
pub struct Enrolment {
    path: PathBuf,
    /// Handed out by `Arc` so a connection attempt reads a consistent identity even if it is
    /// replaced while that attempt is in flight.
    current: RwLock<Arc<Identity>>,
    last: Mutex<Option<Instant>>,
}

impl Enrolment {
    /// Load the device kept at `path`, registering one if there is none.
    pub async fn load_or_register(path: &Path) -> Result<(Self, bool), EnrolmentError> {
        let (identity, registered) = match Identity::load(path)? {
            Some(identity) => (identity, false),
            None => {
                let identity = register().await?;
                identity.save(path)?;
                (identity, true)
            }
        };
        Ok((
            Self {
                path: path.to_path_buf(),
                current: RwLock::new(Arc::new(identity)),
                last: Mutex::new(None),
            },
            registered,
        ))
    }

    /// The device to present right now.
    pub fn current(&self) -> Arc<Identity> {
        Arc::clone(&self.read())
    }

    /// Re-read the identity from disk without calling an upstream API.
    ///
    /// Returns the loaded identity alongside whether the inside tunnel addresses stayed the same
    /// (so a live tunnel can reconnect in place rather than restarting the adapter).
    pub fn reload_from_disk(&self) -> Result<(Arc<Identity>, bool), IdentityError> {
        let Some(next) = Identity::load(&self.path)? else {
            return Err(IdentityError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("identity file not found: {}", self.path.display()),
            )));
        };
        let old = self.current();
        let same_addresses =
            old.assigned_v4 == next.assigned_v4 && old.assigned_v6 == next.assigned_v6;
        let next = Arc::new(next);
        *self.write() = Arc::clone(&next);
        Ok((next, same_addresses))
    }

    /// Register a new device because the endpoint refused the one held, and write it down.
    ///
    /// The new device is saved before it is adopted: a registration that succeeded and then failed
    /// to be written would leave a device existing on Cloudflare's side that nothing on this
    /// machine could ever present again.
    pub async fn refresh(
        &self,
        now: Instant,
    ) -> Result<Result<Arc<Identity>, Refused>, EnrolmentError> {
        if let Some(last) = *self.locked_last()
            && now.duration_since(last) < MIN_INTERVAL
        {
            return Ok(Err(Refused::TooSoon));
        }

        // For custom MASQUE (non-Cloudflare) identities managed externally, reload from disk
        // only when the file actually changed; otherwise signal the host to refresh the lease.
        let current = self.read().clone();
        if matches!(current.license.as_str(), "masque" | "multi-plus")
            || current.access_token.contains('.')
        {
            if let Some(reloaded) = Identity::load(&self.path)?
                && (reloaded.access_token != current.access_token
                    || reloaded.private_key_sec1 != current.private_key_sec1)
            {
                let reloaded = Arc::new(reloaded);
                *self.write() = Arc::clone(&reloaded);
                *self.locked_last() = Some(now);
                return Ok(Ok(reloaded));
            }
            return Ok(Err(Refused::ExternalRefreshRequired));
        }

        let identity = register().await?;
        identity.save(&self.path)?;
        let identity = Arc::new(identity);
        *self.write() = Arc::clone(&identity);
        *self.locked_last() = Some(now);
        Ok(Ok(identity))
    }

    /// Where the device is kept, for a message that has to name it.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A poisoned lock holds an `Arc` to a device that was fully constructed before it was stored;
    /// nothing half-written can be in there. Refusing to hand it out would mean refusing to
    /// connect at all, which is a worse answer than carrying on with the device that works.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Arc<Identity>> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Arc<Identity>> {
        self.current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn locked_last(&self) -> std::sync::MutexGuard<'_, Option<Instant>> {
        self.last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether a refusal to open the tunnel is the endpoint declining this device.
///
/// A client error is the endpoint saying the request was wrong, and the only part of the request
/// that varies is who is making it: the shape is fixed and has worked. A server error is the
/// endpoint having a bad day, which registering a new device does not improve. Everything that is
/// not a refusal at all — a cut handshake, a dead link — is the network, and is the thing the
/// retry schedule already exists for.
pub fn refusal_is_about_the_device(status: http::StatusCode) -> bool {
    status.is_client_error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;

    /// The whole of what decides whether a device is thrown away. Getting it wrong in one direction
    /// abandons a working device on every server hiccup; in the other it never notices an
    /// invalidated one.
    #[test]
    fn only_the_endpoint_declining_us_is_about_the_device() {
        for refused in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::BAD_REQUEST,
            StatusCode::GONE,
        ] {
            assert!(refusal_is_about_the_device(refused), "{refused}");
        }
        for elsewhere in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::OK,
            StatusCode::TEMPORARY_REDIRECT,
        ] {
            assert!(!refusal_is_about_the_device(elsewhere), "{elsewhere}");
        }
    }

    /// Registering creates a real device, so a burst of refusals must not create a burst of them.
    /// Checked without a network: the interval is decided before anything is registered.
    #[tokio::test]
    async fn a_second_refusal_too_soon_registers_nothing() {
        let directory = std::env::temp_dir().join("masqr-enrolment-test");
        std::fs::create_dir_all(&directory).expect("a temporary directory");
        let path = directory.join("identity.json");
        let _ = std::fs::remove_file(&path);

        let enrolment = Enrolment {
            path: path.clone(),
            current: RwLock::new(Arc::new(sample())),
            // As though one had just happened.
            last: Mutex::new(Some(Instant::now())),
        };

        let answer = enrolment
            .refresh(Instant::now())
            .await
            .expect("the interval is decided before the network is touched");
        // Compared on the refusal alone: an `Identity` has no meaningful equality, and asking for
        // one only to write an assertion would put it on the shipping type.
        assert_eq!(answer.err(), Some(Refused::TooSoon));
        assert!(!path.exists(), "nothing was written");
    }

    #[test]
    fn reload_from_disk_updates_identity_in_place_and_detects_address_change() {
        let directory = std::env::temp_dir().join("masqr-enrolment-reload-test");
        std::fs::create_dir_all(&directory).expect("a temporary directory");
        let path = directory.join("identity.json");
        let _ = std::fs::remove_file(&path);

        let initial = sample();
        initial.save(&path).expect("write initial identity");
        let enrolment = Enrolment {
            path: path.clone(),
            current: RwLock::new(Arc::new(initial)),
            last: Mutex::new(None),
        };

        let mut rotated = sample();
        rotated.endpoint_v4 = "198.51.100.10:443".into();
        rotated.license = "masque".into();
        rotated.save(&path).expect("write rotated identity");

        let (reloaded, same_addresses) = enrolment
            .reload_from_disk()
            .expect("reload should succeed with matching inside addresses");
        assert!(same_addresses);
        assert_eq!(reloaded.endpoint_v4, "198.51.100.10:443");
        assert_eq!(enrolment.current().license, "masque");

        let mut moved = rotated;
        moved.assigned_v4 = "172.16.0.99".into();
        moved.save(&path).expect("write moved identity");

        let (reloaded_moved, same_addresses) = enrolment
            .reload_from_disk()
            .expect("reload should report address changes");
        assert!(!same_addresses);
        assert_eq!(reloaded_moved.assigned_v4, "172.16.0.99");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn external_identity_refresh_signals_host_unless_disk_changed() {
        let directory = std::env::temp_dir().join("masqr-enrolment-external-test");
        std::fs::create_dir_all(&directory).expect("a temporary directory");
        let path = directory.join("multi-identity.json");
        let _ = std::fs::remove_file(&path);

        let mut ext = sample();
        ext.license = "multi-plus".into();
        ext.access_token = "claims.signature".into();
        ext.save(&path).expect("write external identity");

        let enrolment = Enrolment {
            path: path.clone(),
            current: RwLock::new(Arc::new(ext)),
            last: Mutex::new(None),
        };

        let same = enrolment
            .refresh(Instant::now())
            .await
            .expect("refresh should inspect disk without network");
        assert_eq!(same.err(), Some(Refused::ExternalRefreshRequired));

        let mut renewed = sample();
        renewed.license = "multi-plus".into();
        renewed.access_token = "new-claims.new-signature".into();
        renewed.save(&path).expect("write renewed external identity");

        let changed = enrolment
            .refresh(Instant::now())
            .await
            .expect("refresh should adopt updated external identity");
        assert_eq!(
            changed.unwrap().access_token,
            "new-claims.new-signature"
        );
        let _ = std::fs::remove_file(&path);
    }

    fn sample() -> Identity {
        Identity {
            device_id: "device".into(),
            access_token: "token".into(),
            license: String::new(),
            private_key_sec1: String::new(),
            endpoint_public_key_pem: String::new(),
            assigned_v4: "172.16.0.2".into(),
            assigned_v6: "2606:4700::1".into(),
            endpoint_h2_v4: "162.159.198.2".into(),
            endpoint_v4: "162.159.198.1".into(),
            endpoint_v6: String::new(),
        }
    }
}
