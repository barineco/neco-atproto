use neco_atproto_core::Cid;

pub trait LexiconRecord: Send + Sync + 'static {}

pub trait Projector<T: LexiconRecord>: Send + Sync {
    fn on_create(
        &mut self,
        repo: &str,
        path: &str,
        cid: &Cid,
        record: &T,
    ) -> Result<(), crate::commit_manager::HookFailure>;
    fn on_update(
        &mut self,
        repo: &str,
        path: &str,
        prev_cid: &Cid,
        cid: &Cid,
        record: &T,
    ) -> Result<(), crate::commit_manager::HookFailure>;
    fn on_delete(
        &mut self,
        repo: &str,
        path: &str,
    ) -> Result<(), crate::commit_manager::HookFailure>;
}
