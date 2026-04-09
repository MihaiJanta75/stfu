/// Exit code constants matching psst's semantic codes.
pub const EXIT_SUCCESS: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_USER_ERROR: i32 = 2; // Invalid input, missing args
pub const EXIT_NO_VAULT: i32 = 3; // Vault not found
pub const EXIT_AUTH_FAILED: i32 = 5; // Wrong password
