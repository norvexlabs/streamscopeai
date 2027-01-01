//! Asks the admin service about the person an app's token names
//! (`POST /api/v2/edge/admit`).

use futures::FutureExt as _;
use futures::future::BoxFuture;
use streamscope_core::proxy::app_door::{Admission, AskAdmission};
use streamscope_edge_api::admit::{AdmitRequest, AdmitResponse};

use crate::admin_service::AdminService;

impl AskAdmission for AdminService {
    fn ask(&self, token: String) -> BoxFuture<'static, Option<Admission>> {
        let admin = self.clone();
        async move {
            match AdminService::ask(&admin, "admit", &AdmitRequest { token }).await {
                Ok(AdmitResponse::Admitted { app_id, member }) => Some(Admission::Admitted { app_id, member }),
                Ok(AdmitResponse::Refused { message }) => Some(Admission::Refused(message)),
                Err(e) => {
                    tracing::warn!("apps: the admin service did not answer about a new person: {e}");
                    None
                }
            }
        }
        .boxed()
    }
}
