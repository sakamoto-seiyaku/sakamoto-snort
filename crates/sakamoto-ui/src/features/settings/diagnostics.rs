use super::Store;
use crate::app::Coordinator;

impl Store {
    pub(crate) fn run_diagnostics(self, app: Coordinator) {
        if !app.context().capabilities.health_ping {
            return;
        }
        app.spawn_task(async move {
            let diag = app.context().run_diagnostics().await;
            self.diagnostics.set(Some(diag));
        });
    }
}
