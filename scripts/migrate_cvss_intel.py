#!/usr/bin/env python3
"""Migration script to populate attack_vector and requires_auth from CVSS vectors.

This script updates existing Intel records with data extracted from CVSS vectors
stored in the CVE table.
"""

import sys
from pathlib import Path

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from sqlalchemy import select
from cve_exchange.config import settings
from cve_exchange.db import DatabaseManager
from cve_exchange.models import CVE, Intel
from cve_exchange.classify import parse_cvss_vector, classify_cve
import json


def migrate_cvss_intel():
    """Update all Intel records with CVSS-derived data."""
    db = DatabaseManager(settings.db_path)

    updated = 0
    errors = 0
    total = 0

    print("=" * 60)
    print("  CVSS Intel Migration")
    print("=" * 60)

    with db.session() as session:
        # Get all CVEs with CVSS vectors
        stmt = select(CVE).where(CVE.cvss_v3_vector.isnot(None))
        cves = session.execute(stmt).scalars().all()
        total = len(cves)
        print(f"\nFound {total} CVEs with CVSS vectors")

        for i, cve in enumerate(cves):
            try:
                # Get or create Intel record
                intel_stmt = select(Intel).where(Intel.cve_id == cve.cve_id)
                intel = session.execute(intel_stmt).scalar_one_or_none()

                if not intel:
                    intel = Intel(cve_id=cve.cve_id)
                    session.add(intel)

                # Parse CVSS vector
                cvss_vector = cve.cvss_v3_vector
                if cvss_vector:
                    cvss_data = parse_cvss_vector(cvss_vector)
                    intel.attack_vector = cvss_data.attack_vector
                    intel.requires_auth = cvss_data.requires_auth
                    intel.user_interaction = cvss_data.user_interaction

                # Classify CVE
                cwe_list = json.loads(cve.cwe) if cve.cwe else []
                cwe_str = str(cwe_list[0]) if cwe_list else None
                classification = classify_cve(
                    description=cve.description,
                    cwe=cwe_str,
                    cvss_vector=cvss_vector,
                    cvss_score=cve.cvss_v3_score,
                )
                if classification.vuln_types:
                    intel.vuln_types = json.dumps(classification.vuln_types)
                intel.is_rce = classification.is_rce

                updated += 1

                if (i + 1) % 500 == 0:
                    session.commit()
                    print(f"  Processed {i + 1}/{total} CVEs...")

            except Exception as e:
                errors += 1
                if errors <= 5:
                    print(f"  Error processing {cve.cve_id}: {e}")

        session.commit()

    print("\n" + "=" * 60)
    print(f"  Migration Complete")
    print("=" * 60)
    print(f"  Total CVEs:  {total}")
    print(f"  Updated:     {updated}")
    print(f"  Errors:      {errors}")
    print("=" * 60)

    # Show sample results
    print("\nSample results (first 5 with network attack vector):")
    with db.session() as session:
        stmt = select(Intel).where(Intel.attack_vector == "network").limit(5)
        samples = session.execute(stmt).scalars().all()
        for intel in samples:
            print(f"  {intel.cve_id}: AV={intel.attack_vector}, PR={intel.requires_auth}, RCE={intel.is_rce}")


if __name__ == "__main__":
    migrate_cvss_intel()
