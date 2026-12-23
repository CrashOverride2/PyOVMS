"""The page behind the link in a confirmation mail; no login, the token is the permission."""
from urllib.parse import quote_plus

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app import crud
from app.csrf_protection import verify_csrf_token
from app.database import get_db
from app.services import email_target_confirmation
from app.utils.i18n_markers import N_
from . import get_common_template_vars, get_translator, templates

router = APIRouter(prefix="/email-target", tags=["Web UI - E-mail targets"])


def _page(request: Request, state: str, target=None):
    # 200 for a dead link as well: nginx replaces the body of a 404 with its own page.
    return templates.TemplateResponse(request, "confirm_email_target.html", {
        **get_common_template_vars(request, None),
        "page_title": N_("Confirm E-mail Notifications"),
        "state": state,
        "address": target.endpoint if target else None,
        "vehicle_id": target.vehicle.vehicle_id if target else None,
        "valid_days": email_target_confirmation.VALID_DAYS,
    })


def _target(db: Session, token: str):
    named = email_target_confirmation.read_token(token)
    return crud.push_subscription.get_email_target(db, *named) if named else None


@router.get("/confirm/{token}", response_class=HTMLResponse, name="ui_confirm_email_target")
def ui_confirm_email_target_route(request: Request, token: str, db: Session = Depends(get_db)):
    target = _target(db, token)
    if target is None:
        return _page(request, "invalid")
    return _page(request, "done" if target.confirmed else "ask", target)


@router.post("/confirm/{token}", response_class=HTMLResponse, name="ui_confirm_email_target_submit")
def ui_confirm_email_target_submit_route(
    request: Request, token: str, csrf_token: str = Form(...), db: Session = Depends(get_db)
):
    try:
        verify_csrf_token(request, csrf_token)
    except HTTPException as e:
        _ = get_translator(request)
        url = request.url_for("ui_confirm_email_target", token=token)
        return RedirectResponse(f"{url}?error_message={quote_plus(_(str(e.detail)))}",
                                status_code=status.HTTP_303_SEE_OTHER)
    target = _target(db, token)
    if target is None:
        return _page(request, "invalid")
    target.confirmed = True
    db.commit()
    return _page(request, "done", target)
