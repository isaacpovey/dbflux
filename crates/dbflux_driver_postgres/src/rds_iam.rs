use std::process::{Command, Stdio};

use dbflux_core::{DbError, secrecy::SecretString};
use url::Url;

pub(super) struct Endpoint {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
    pub root_cert: Option<String>,
    region: Option<String>,
    profile: Option<String>,
}

impl Endpoint {
    pub(super) fn parse(uri: &str) -> Result<Self, DbError> {
        let invalid = || {
            DbError::InvalidProfile("RDS IAM requires a PostgreSQL URI with an endpoint and database username, without embedded credentials.".into())
        };
        let parsed = Url::parse(uri).map_err(|_| invalid())?;
        if !matches!(parsed.scheme(), "postgresql" | "postgres")
            || parsed.password().is_some()
            || parsed.username().is_empty()
            || parsed.fragment().is_some()
        {
            return Err(invalid());
        }
        let host = parsed
            .domain()
            .filter(|name| {
                name.split('.').all(|part| {
                    !part.is_empty() && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            })
            .ok_or_else(invalid)?;
        let user = urlencoding::decode(parsed.username())
            .map_err(|_| invalid())?
            .into_owned();
        let database =
            urlencoding::decode(parsed.path().trim_start_matches('/')).map_err(|_| invalid())?;
        let mut endpoint = Self {
            host: host.to_owned(),
            port: parsed.port().unwrap_or(5432),
            database: if database.is_empty() {
                user.clone()
            } else {
                database.into_owned()
            },
            user,
            root_cert: None,
            region: None,
            profile: None,
        };
        let mut seen = std::collections::HashSet::new();
        for (key, value) in parsed.query_pairs() {
            let key = key.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                return Err(DbError::InvalidProfile(
                    "Repeated RDS IAM URI option.".into(),
                ));
            }
            match key.as_str() {
                "dbfluxauth" if value.eq_ignore_ascii_case("rds-iam") => {}
                "sslmode" if value == "verify-full" => {}
                "sslrootcert" => endpoint.root_cert = Some(value.into_owned()),
                "awsregion" => endpoint.region = Some(value.into_owned()),
                "awsprofile" => endpoint.profile = Some(value.into_owned()),
                _ => return Err(DbError::InvalidProfile("Unsupported RDS IAM URI option. Use verified TLS and supply credentials through your AWS profile.".into())),
            }
        }
        Ok(endpoint)
    }

    pub(super) fn generate_token(&self) -> Result<SecretString, DbError> {
        let mut command = self.command();
        let output = command.output().map_err(|_| {
            DbError::connection_failed("Cannot run the AWS CLI to generate an RDS IAM token.")
        })?;
        if !output.status.success() {
            return Err(DbError::connection_failed(
                "RDS token generation failed. Check your AWS profile, login and region.",
            ));
        }
        let mut token = String::from_utf8(output.stdout).map_err(|_| {
            DbError::connection_failed("The AWS CLI returned an invalid RDS token.")
        })?;
        token.truncate(token.trim_end().len());
        if token.is_empty() || token.contains(char::is_whitespace) {
            return Err(DbError::connection_failed(
                "The AWS CLI returned an invalid RDS token.",
            ));
        }
        Ok(SecretString::from(token))
    }

    fn command(&self) -> Command {
        let mut command = Command::new("aws");
        dbflux_core::child_environment::restore_child_environment(&mut command);
        command
            .args(["rds", "generate-db-auth-token"])
            .arg(format!("--hostname={}", self.host))
            .arg(format!("--port={}", self.port))
            .arg(format!("--username={}", self.user))
            .env("AWS_CLI_AUTO_PROMPT", "off")
            .env("AWS_PAGER", "")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        if let Some(region) = &self.region {
            command.arg(format!("--region={region}"));
        }
        if let Some(profile) = &self.profile {
            command.arg(format!("--profile={profile}"));
        }
        command
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rds_iam_signs_the_verified_destination_and_decoded_user() {
        let endpoint = Endpoint::parse("postgresql://db%20reader@db.example:5433/app?dbfluxAuth=rds-iam&awsRegion=us-east-1&awsProfile=work&sslrootcert=%2Ftmp%2Fca.pem").unwrap();
        let command = endpoint.command();
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(
            args,
            [
                "rds",
                "generate-db-auth-token",
                "--hostname=db.example",
                "--port=5433",
                "--username=db reader",
                "--region=us-east-1",
                "--profile=work"
            ]
        );
        assert_eq!(endpoint.root_cert.as_deref(), Some("/tmp/ca.pem"));
        assert_eq!(endpoint.database, "app");
    }

    #[test]
    fn rds_iam_rejects_passwords_downgrades_and_destination_overrides() {
        for option in [
            "password=secret",
            "sslmode=prefer",
            "sslmode=require",
            "host=other",
            "awsProfile=a&awsProfile=b",
        ] {
            assert!(
                Endpoint::parse(&format!("postgres://u@db/app?dbfluxAuth=rds-iam&{option}"))
                    .is_err()
            );
        }
        assert!(Endpoint::parse("postgres://u:secret@db/app?dbfluxAuth=rds-iam").is_err());
    }
}
