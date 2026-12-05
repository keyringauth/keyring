//! The public counterparts of the PHP package's services an application
//! calls from its own code: what a session proved, the sessions registry,
//! and step-up from a controller. Each wraps what Keyring's own routes and
//! middleware run, so the two never disagree.

mod assurance;
mod keyring;
mod sessions;
mod step_up;
mod user_keyring;

pub use self::assurance::{Assurance, SessionAssurance};
pub use self::keyring::{client_ip, describe_device, has_factor, registered_factors};
pub use self::sessions::{RegisteredSession, Sessions};
pub use self::step_up::StepUp;
pub use self::user_keyring::{KeyringAuthenticator, UserKeyring};
