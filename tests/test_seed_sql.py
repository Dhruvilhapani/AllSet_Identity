"""db/005_seed_permissions.sql must match the seed JSON it is generated from.

The JSON is what the equivalence test checks, so a hand edit to the SQL, or a
JSON change without regenerating, would ship grants nobody tested.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_committed_seed_sql_matches_the_seed_json():
    spec = importlib.util.spec_from_file_location('build_seed_sql', ROOT / 'scripts' / 'build_seed_sql.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    committed = (ROOT / 'db' / '005_seed_permissions.sql').read_text(encoding='utf-8')
    assert committed == module.build(), 'run: python scripts/build_seed_sql.py'


def test_allset_gets_every_feature_in_the_catalogue():
    """db/006_tenancy.sql switches on, for AllSet, the features named in
    app/permissions/seed/features.json. A feature added to one and not the
    other would be off for AllSet, which for a service-level feature means
    nobody at AllSet can reach that service."""
    import re

    from app.permissions.catalogue import load_features

    sql = (ROOT / 'db' / '006_tenancy.sql').read_text(encoding='utf-8')
    listed = re.search(r"from unnest\(array\[(.*?)\]\) f", sql, re.S)
    assert listed, 'the AllSet feature list moved; update this test'
    assert sorted(re.findall(r"'([a-z_]+)'", listed.group(1))) == sorted(load_features())


def test_the_allset_id_is_the_same_everywhere():
    from app.permissions.catalogue import ALLSET_TENANT_ID
    from tests.conftest import ALLSET

    sql = (ROOT / 'db' / '006_tenancy.sql').read_text(encoding='utf-8')
    assert ALLSET == ALLSET_TENANT_ID
    assert set(re.findall(r"'([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})'", sql)) \
        == {ALLSET_TENANT_ID}
