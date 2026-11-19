use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! id_type {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self(Uuid::parse_str(s)?))
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }
    };
}

id_type!(EngagementId);
id_type!(AssetId);
id_type!(EndpointId);
id_type!(FindingId);
id_type!(EvidenceId);
id_type!(ChainId);
id_type!(LeadId);
id_type!(ProbeRunId);
id_type!(RaceRunId);
id_type!(FsmModelId);
id_type!(NativeTargetId);
id_type!(CampaignId);
id_type!(CrashId);
id_type!(SmtQueryId);
id_type!(AgentSessionId);
id_type!(WorkItemId);
id_type!(ApprovalId);
