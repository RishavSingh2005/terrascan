"""Operator-only membership provisioning. Run with a privileged DB administration identity.

Example:
  $env:TERRASCAN_MEMBERSHIP_ADMIN_DATABASE_URL = 'postgresql+psycopg://admin:...@db/terrascan'
  python scripts/provision-membership.py --organisation-id 12 --subject 'oidc|user-sub' --role analyst
"""
import argparse
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from terrascan.models import OrganisationMembership

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--organisation-id', type=int, required=True)
parser.add_argument('--subject', required=True, help='Exact OIDC sub claim; never an email guessed by the app')
parser.add_argument('--role', choices=['owner', 'admin', 'analyst', 'viewer'], default='viewer')
args = parser.parse_args()
DATABASE_URL = os.getenv("TERRASCAN_MEMBERSHIP_ADMIN_DATABASE_URL", "")
if not DATABASE_URL.startswith("postgresql"):
    parser.error("set TERRASCAN_MEMBERSHIP_ADMIN_DATABASE_URL to a privileged PostgreSQL URL; never use the runtime app role")
if len(args.subject) > 255 or not args.subject.strip():
    parser.error('subject must be 1..255 characters')
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
with Session(engine) as db:
    row = db.scalar(select(OrganisationMembership).where(
        OrganisationMembership.organisation_id == args.organisation_id,
        OrganisationMembership.subject == args.subject))
    if row:
        row.role, row.active = args.role, True
    else:
        row = OrganisationMembership(organisation_id=args.organisation_id,
                                     subject=args.subject, role=args.role, active=True)
        db.add(row)
    db.commit()
    print(f'Membership provisioned: organisation={args.organisation_id}, role={args.role}')
