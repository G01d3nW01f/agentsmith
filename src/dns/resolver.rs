use anyhow::Result;
use hickory_resolver::TokioResolver;

pub async fn create_resolver() -> Result<TokioResolver> {
    let resolver = TokioResolver::builder_tokio()?.build()?;

    Ok(resolver)
}
