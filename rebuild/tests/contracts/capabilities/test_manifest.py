"""Synthetic declarations only; never read an artifact or invoke a capability."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import unittest

from packages.contracts.capabilities.manifest import (
    CapabilityManifest, CapabilityManifestError, FixtureLimits, FixturePrivileges,
    IntegrityParameters, IDENTITY_DOMAIN, MAX_METADATA_BYTES,
)


class ManifestProof(unittest.TestCase):
    def manifest(self, content=b"synthetic\x00fixture"):
        return CapabilityManifest(
            IntegrityParameters(hashlib.sha256(content).hexdigest(), len(content)),
            FixtureLimits(1024, 512, 100, 50, 1024 * 1024))

    def refusal(self, code, factory):
        with self.assertRaises(CapabilityManifestError) as caught:
            factory()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))

    def test_01_pinned_portable_deterministic_identity(self):
        first, second = self.manifest(), self.manifest()
        self.assertEqual(first, second)
        self.assertEqual(first.metadata(), second.metadata())
        metadata = first.metadata()
        self.assertEqual(metadata["schema_version"], 1)
        self.assertEqual(metadata["tool_id"], "omniforge.fixture.artifact-integrity")
        self.assertEqual(metadata["tool_revision"], "1")
        self.assertEqual(metadata["status"], "inert_declaration")
        self.assertEqual(metadata["integrity_verdict"], "not_evaluated")
        self.assertEqual(metadata["input"]["media_type"], "application/octet-stream")
        self.assertEqual(metadata["output"]["media_type"], "application/json")
        self.assertTrue(all(value is False for value in metadata["privileges"].values()))
        identity = first._identity_record()
        encoded = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(first.manifest_sha256, hashlib.sha256(IDENTITY_DOMAIN.encode()+b"\x00"+encoded).hexdigest())
        self.assertLessEqual(len(json.dumps(metadata).encode()), MAX_METADATA_BYTES)

    def test_02_each_admitted_parameter_and_limit_changes_identity(self):
        original = self.manifest()
        variants = [replace(original, parameters=replace(original.parameters, expected_sha256="0"*64)),
                    replace(original, parameters=replace(original.parameters, expected_bytes=1))]
        for key, value in (("input_bytes",1023), ("output_bytes",513), ("wall_time_ms",101),
                           ("cpu_time_ms",51), ("memory_bytes",1048577)):
            variants.append(replace(original, limits=replace(original.limits, **{key:value})))
        self.assertEqual(len({original.id, *(v.id for v in variants)}), len(variants)+1)
        self.assertTrue(all(v.manifest_sha256 != original.manifest_sha256 for v in variants))

    def test_03_frozen_records_and_fresh_nested_metadata(self):
        manifest = self.manifest()
        for value, field in ((manifest,"tool_id"), (manifest.parameters,"expected_bytes"),
                             (manifest.limits,"input_bytes"), (manifest.privileges,"network")):
            with self.assertRaises(FrozenInstanceError): setattr(value,field,None)
        metadata = manifest.metadata()
        metadata["parameters"]["expected_sha256"] = "changed"
        metadata["privileges"]["network"] = True
        self.assertEqual(manifest, self.manifest())
        self.assertFalse(manifest.metadata()["privileges"]["network"])

    def test_04_zero_and_binary_fixture_declarations(self):
        for content in (b"", b"\x00\xff\x80\r\n", b"a"*(1024*1024)):
            parameters = IntegrityParameters(hashlib.sha256(content).hexdigest(),len(content))
            manifest = CapabilityManifest(parameters,FixtureLimits(len(content),4096,1000,1000,16*1024*1024))
            self.assertEqual(manifest.parameters.expected_bytes,len(content))
            self.assertNotIn("content",manifest.metadata())
            self.assertEqual(manifest.metadata()["integrity_verdict"],"not_evaluated")

    def test_05_wrong_tool_version_operation_or_media_refuses(self):
        original = self.manifest()
        for key, value in (("schema_version",True),("schema_version",2),("tool_id","PRIVATE_SENTINEL"),
                           ("tool_revision","2"),("operation","PRIVATE_SENTINEL")):
            self.refusal("unsupported_tool",lambda key=key,value=value:replace(original,**{key:value}))
        for key in ("input_media_type","output_media_type"):
            self.refusal("invalid_media",lambda key=key:replace(original,**{key:"PRIVATE_SENTINEL"}))

    def test_06_privilege_escalations_and_bool_aliases_refuse(self):
        for key in ("network","hardware","host_filesystem","process_launch","shell"):
            for value in (True,0,None,"PRIVATE_SENTINEL"):
                self.refusal("privilege_refused",lambda key=key,value=value:FixturePrivileges(**{key:value}))

    def test_07_parameter_types_sizes_and_digest_refuse(self):
        for digest in ("A"*64,"g"*64,"0"*63,"PRIVATE_SENTINEL",b"0"*64,None):
            self.refusal("invalid_parameters",lambda digest=digest:IntegrityParameters(digest,0))
        for size in (True,False,-1,1024*1024+1,1.0,"PRIVATE_SENTINEL",None):
            self.refusal("invalid_parameters",lambda size=size:IntegrityParameters("0"*64,size))

    def test_08_limit_bounds_relations_and_types_refuse(self):
        original = self.manifest()
        for key, value in (("input_bytes",-1),("input_bytes",1024*1024+1),("output_bytes",255),
                           ("output_bytes",4097),("wall_time_ms",0),("wall_time_ms",1001),
                           ("cpu_time_ms",101),("memory_bytes",65535),("memory_bytes",16*1024*1024+1)):
            self.refusal("invalid_limits",lambda key=key,value=value:replace(original.limits,**{key:value}))
        for key in ("input_bytes","output_bytes","wall_time_ms","cpu_time_ms","memory_bytes"):
            for value in (True,1.0,float("inf"),float("nan"),"PRIVATE_SENTINEL",None):
                self.refusal("invalid_limits",lambda key=key,value=value:replace(original.limits,**{key:value}))
        self.refusal("invalid_limits",lambda:replace(original,limits=replace(original.limits,input_bytes=0)))

    def test_09_closed_record_types_refuse_mutable_and_subclass_inputs(self):
        original = self.manifest()
        class CustomParameters(IntegrityParameters): pass
        for key, value in (("parameters",{}),("parameters",CustomParameters("0"*64,0)),
                           ("limits",{}),("privileges",{})):
            self.refusal("invalid_record",lambda key=key,value=value:replace(original,**{key:value}))


if __name__ == "__main__":
    unittest.main()
