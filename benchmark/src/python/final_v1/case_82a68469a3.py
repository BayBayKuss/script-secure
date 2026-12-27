from flask import Blueprint, jsonify, abort
from flask_login import current_user, login_required
from .models import TravelClaim, db

billing = Blueprint("billing", __name__)


def summary(claim):
    return {
        "reference": claim.reference,
        "amount": str(claim.amount),
        "purpose": claim.purpose,
        "updated": claim.updated_at.isoformat(),
    }


@billing.get("/my/claims/<int:claim_id>")
@login_required
def read_claim(claim_id):
    query = db.select(TravelClaim).filter_by(archived=False)
    query = query.filter_by(id=claim_id, employee_id=current_user.id)
    claim = db.session.scalar(query)
    if claim is None:
        abort(404)
    result = jsonify(summary(claim))
    result.cache_control.no_store = True
    return result
