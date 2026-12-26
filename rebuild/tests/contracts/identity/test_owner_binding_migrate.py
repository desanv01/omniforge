"""Opt-in staged 0010 wiring over fake migration ports; no config or DB access."""
from contextlib import redirect_stdout
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from alembic.config import Config
from alembic.script import ScriptDirectory

from infra.core import migrate
from services.api.db import MIGRATION


class OwnerBindingMigrationTests(unittest.TestCase):
    def test_exact_targets_preserve_default_and_historic_behavior(self):
        self.assertEqual(migrate.DEFAULT, migrate.JOURNAL)
        self.assertEqual(MIGRATION, '0009_provider_diagnostics')
        self.assertEqual(migrate.TARGETS, (migrate.STABLE, migrate.JOURNAL, migrate.OWNER_BINDING,
                                           migrate.GROUP1, migrate.GROUP2, migrate.GROUP3, migrate.PREVIEW, migrate.GROUP4, migrate.WORKBENCH, migrate.JOURNAL5, migrate.DOCUMENTS5, migrate.GROUP5))
        for current, target in ((None, migrate.STABLE), (migrate.STABLE, migrate.STABLE),
                                (None, migrate.JOURNAL), (migrate.STABLE, migrate.JOURNAL),
                                (migrate.JOURNAL, migrate.JOURNAL)):
            calls = []
            with self.subTest(current=current, target=target):
                self.assertEqual(migrate.upgrade(target, read_current=lambda: current, apply=calls.append), target)
                self.assertEqual(calls, [target])
        calls = []
        self.assertEqual(migrate.upgrade(read_current=lambda: None, apply=calls.append), migrate.JOURNAL)
        self.assertEqual(calls, [migrate.JOURNAL])

    def test_explicit_owner_target_fresh_upgrade_and_repeat_dispatch_exactly_once(self):
        # Same-target delegation preserves Alembic's ordinary no-op semantics;
        # it must not seed, stamp, infer an unrecognized head or replay custom SQL.
        for current in (None, migrate.HISTORY[0], migrate.STABLE, migrate.JOURNAL, migrate.OWNER_BINDING):
            calls = []
            with self.subTest(current=current):
                self.assertEqual(migrate.upgrade(migrate.OWNER_BINDING,
                    read_current=lambda: current, apply=calls.append), migrate.OWNER_BINDING)
                self.assertEqual(calls, [migrate.OWNER_BINDING])

    def test_owner_head_refuses_old_targets_and_implicit_default_without_apply(self):
        for target in (migrate.STABLE, migrate.JOURNAL):
            apply = unittest.mock.Mock()
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                migrate.upgrade(target, read_current=lambda: migrate.OWNER_BINDING, apply=apply)
            apply.assert_not_called()
        apply = unittest.mock.Mock()
        with self.assertRaises(RuntimeError):
            migrate.upgrade(read_current=lambda: migrate.OWNER_BINDING, apply=apply)
        apply.assert_not_called()

    def test_bad_targets_and_unknown_heads_refuse_before_application(self):
        for target in (None, True, 'head', '0010', migrate.OWNER_BINDING + ' ', '+1'):
            with self.subTest(target=target), patch.object(migrate, 'current_revision') as read:
                apply = unittest.mock.Mock()
                with self.assertRaises(ValueError):
                    migrate.upgrade(target, apply=apply)
                read.assert_not_called()
                apply.assert_not_called()
        for current in ('0011_future', 'unexpected', '0010_owner_oidc_binding '):
            apply = unittest.mock.Mock()
            with self.subTest(current=current), self.assertRaises(RuntimeError):
                migrate.upgrade(migrate.OWNER_BINDING, read_current=lambda: current, apply=apply)
            apply.assert_not_called()

    def test_cli_preserves_default_and_accepts_exact_explicit_owner_target(self):
        with patch.object(migrate, 'upgrade') as upgrade, redirect_stdout(io.StringIO()):
            migrate.main([])
            upgrade.assert_called_once_with(migrate.JOURNAL)
            for target in migrate.TARGETS:
                upgrade.reset_mock()
                migrate.main(['--target', target])
                upgrade.assert_called_once_with(target)

    def test_real_alembic_command_port_receives_closed_target_without_running_env(self):
        with patch('alembic.command.upgrade') as command:
            migrate.upgrade(migrate.OWNER_BINDING, read_current=lambda: migrate.JOURNAL)
        command.assert_called_once()
        config, target = command.call_args.args
        self.assertIs(type(config), Config)
        self.assertEqual(target, migrate.OWNER_BINDING)
        self.assertEqual(Path(config.get_main_option('script_location')).resolve(),
                         Path(__file__).resolve().parents[3] / 'migrations')

    def test_shipped_revision_graph_has_forward_only_fresh_upgrade_and_empty_repeat(self):
        config = Config()
        config.set_main_option('script_location', str(Path(__file__).resolve().parents[3] / 'migrations'))
        scripts = ScriptDirectory.from_config(config)
        # Pure source graph traversal only, never env.py/DDL. The installed
        # Alembic planner is also used by the separately reviewed real fixture.
        fresh = tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.OWNER_BINDING, None))
        upgrade = tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.OWNER_BINDING, migrate.JOURNAL))
        repeat = tuple(scripts._upgrade_revs(migrate.OWNER_BINDING, migrate.OWNER_BINDING))
        historical = tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.JOURNAL, migrate.STABLE))
        self.assertEqual(fresh, migrate.HISTORY[:-9])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP1, None)),
                         migrate.HISTORY[:-8])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP2, None)),
                         migrate.HISTORY[:-7])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP3, None)),
                         migrate.HISTORY[:-6])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP4, None)),
                         migrate.HISTORY[:-4])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.WORKBENCH, None)),
                         migrate.HISTORY[:-3])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.JOURNAL5, None)),
                         migrate.HISTORY[:-2])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.DOCUMENTS5, None)),
                         migrate.HISTORY[:-1])
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP5, None)),
                         migrate.HISTORY)
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP4, migrate.GROUP3)),
                         (migrate.PREVIEW, migrate.GROUP4,))
        self.assertEqual(tuple(scripts._upgrade_revs(migrate.GROUP4, migrate.GROUP4)), ())
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP3, migrate.GROUP2)),
                         (migrate.GROUP3,))
        self.assertEqual(tuple(scripts._upgrade_revs(migrate.GROUP3, migrate.GROUP3)), ())
        self.assertEqual(tuple(step.revision.revision for step in scripts._upgrade_revs(migrate.GROUP2, migrate.GROUP1)),
                         (migrate.GROUP2,))
        self.assertEqual(tuple(scripts._upgrade_revs(migrate.GROUP2, migrate.GROUP2)), ())
        self.assertEqual(upgrade, (migrate.OWNER_BINDING,))
        self.assertEqual(repeat, ())
        self.assertEqual(historical, (migrate.JOURNAL,))

    def test_apply_failure_is_not_success_or_a_retry(self):
        apply = unittest.mock.Mock(side_effect=RuntimeError('synthetic apply failure'))
        with self.assertRaises(RuntimeError):
            migrate.upgrade(migrate.OWNER_BINDING, read_current=lambda: migrate.JOURNAL, apply=apply)
        apply.assert_called_once_with(migrate.OWNER_BINDING)

    def test_authority9_allows_exact_reviewed_source_head_but_plans_only_nine(self):
        from tests.integration.core import worker_authority_ci as authority
        config = Config()
        config.set_main_option('script_location', str(Path(__file__).resolve().parents[3] / 'migrations'))
        scripts = ScriptDirectory.from_config(config)
        self.assertEqual(authority.MIGRATION, migrate.JOURNAL)
        self.assertEqual(scripts.get_heads(), [authority.SOURCE_HEAD])
        authority.require_migration_graph(scripts)
        steps = tuple(step.revision.revision for step in scripts._upgrade_revs(authority.MIGRATION, None))
        self.assertEqual(steps, migrate.HISTORY[:-10])
        self.assertNotIn(migrate.OWNER_BINDING, steps)
        self.assertEqual(tuple(scripts._upgrade_revs(authority.MIGRATION, authority.MIGRATION)), ())
        source = Path(authority.__file__).read_text(encoding='utf-8')
        self.assertIn('script._upgrade_revs(MIGRATION,revision)', source)
        self.assertIn('destination_rev=MIGRATION', source)

    def test_authority9_graph_refuses_unknown_branches_extra_parents_and_dependencies(self):
        from tests.integration.core import worker_authority_ci as authority
        def script(heads, parent=authority.DOCUMENTS5, dependency=None):
            nodes = {authority.SOURCE_HEAD: SimpleNamespace(revision=authority.SOURCE_HEAD,
                down_revision=parent, dependencies=dependency),
                authority.DOCUMENTS5: SimpleNamespace(revision=authority.DOCUMENTS5, down_revision=authority.JOURNAL5, dependencies=None),
                authority.JOURNAL5: SimpleNamespace(revision=authority.JOURNAL5, down_revision=authority.WORKBENCH, dependencies=None),
                authority.WORKBENCH: SimpleNamespace(revision=authority.WORKBENCH, down_revision=authority.REVIEW, dependencies=None),
                authority.REVIEW: SimpleNamespace(revision=authority.REVIEW, down_revision=authority.PREVIEW, dependencies=None),
                authority.PREVIEW: SimpleNamespace(revision=authority.PREVIEW, down_revision=authority.GROUP3, dependencies=None),
                authority.GROUP3: SimpleNamespace(revision=authority.GROUP3,
                    down_revision=authority.GROUP2, dependencies=None),
                authority.GROUP2: SimpleNamespace(revision=authority.GROUP2,
                    down_revision=authority.GROUP1, dependencies=None),
                authority.GROUP1: SimpleNamespace(revision=authority.GROUP1,
                    down_revision=authority.OWNER_BINDING, dependencies=None),
                authority.OWNER_BINDING: SimpleNamespace(revision=authority.OWNER_BINDING,
                    down_revision=authority.MIGRATION, dependencies=None),
                authority.MIGRATION: SimpleNamespace(revision=authority.MIGRATION,
                    down_revision=migrate.STABLE, dependencies=None)}
            return SimpleNamespace(get_heads=lambda: heads, get_revision=nodes.get)
        authority.require_migration_graph(script([authority.MIGRATION]))
        authority.require_migration_graph(script([authority.OWNER_BINDING]))
        authority.require_migration_graph(script([authority.GROUP1]))
        authority.require_migration_graph(script([authority.GROUP2]))
        authority.require_migration_graph(script([authority.GROUP3]))
        authority.require_migration_graph(script([authority.SOURCE_HEAD]))
        for heads in ([], ['0011_future'], [authority.MIGRATION, authority.SOURCE_HEAD],
                      [authority.SOURCE_HEAD, 'other_branch']):
            with self.subTest(heads=heads), self.assertRaises(RuntimeError):
                authority.require_migration_graph(script(heads))
        for parent in (None, migrate.STABLE, authority.MIGRATION, authority.OWNER_BINDING, authority.GROUP1,
                       (authority.MIGRATION,), (authority.MIGRATION, 'other_parent')):
            with self.subTest(parent=parent), self.assertRaises(RuntimeError):
                authority.require_migration_graph(script([authority.SOURCE_HEAD], parent))
        with self.assertRaises(RuntimeError):
            authority.require_migration_graph(script([authority.SOURCE_HEAD], dependency='other_branch'))


if __name__ == '__main__':
    unittest.main()
