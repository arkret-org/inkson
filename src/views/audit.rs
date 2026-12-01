//! Access-audit deep link into the shared activity inspector.
use std::rc::Rc;

use glory::Scope;

use crate::presentation::{InksonContext, View};

pub fn page(scope: &Scope, context: Rc<InksonContext>, _route: crate::routes::Route) -> View {
    super::developer::page(scope, context, crate::routes::Route::Audit)
}
