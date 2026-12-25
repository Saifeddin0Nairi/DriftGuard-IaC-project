"""The code may not leave the lab: the reader of Terraform files, and the two checks that use it."""
import json
import os

import pytest

from driftguard.hcl import Reader, plain, read_blocks, unreadable
from driftguard.local_only import check_code, check_plan
from driftguard.settings import ROOT, DriftGuardError, ScanError
from driftguard.terraform import Terraform


@pytest.mark.parametrize("text, wanted", [
    ("a { b = 1 }", [("a", [], {"b": "1"})]),
    ("provider aws {\n  profile = \"x\"\n}", [("provider", ["aws"], {"profile": '"x"'})]),
    ('a "b" { # x { "\n // }\n /* } " \n */ c = 1 # "\n}', [("a", ["b"], {"c": "1 # \""})]),
    ('a {\n b = "x ${foo("}", { c = "${d}" })} y"\n}', [("a", [], {"b": '"x ${foo("}", { c = "${d}" })} y"'})]),
    ('a {\n b = "$${not} \\" }"\n c = 2\n}', [("a", [], {"b": '"$${not} \\" }"', "c": "2"})]),
    ('a {\n b = <<-EOT\n   } " { EOT x\n   EOT\n c = 3\n}', [("a", [], {"b": '<<-EOT\n   } " { EOT x\n   EOT', "c": "3"})]),
    ("a {\n b = [\n  1, # ]\n  { x = 2 }\n ]\n}", [("a", [], {"b": "[\n  1, # ]\n  { x = 2 }\n ]"})]),
    ('a {\n b = "%{ if x }y%{ endif }"\n}', [("a", [], {"b": '"%{ if x }y%{ endif }"'})]),
])
def test_reading_blocks(text, wanted):
    assert [(block.kind, block.labels, block.arguments) for block in Reader(text).body(inside=False)[1]] == wanted


@pytest.mark.parametrize("text", ["a {\n b = 1", "a {}\n}", 'a {\n b = "x\n}', "a {\n b = [1\n}", "a {\n b = <<X\n foo\n}", "a = = {", "a {\n b = )\n}", "b = 1"])
def test_what_cannot_be_read_is_an_error(tmp_path, text):
    (tmp_path / "x.tf").write_text(text)
    with pytest.raises(ScanError, match="cannot read x.tf"):
        read_blocks(tmp_path)


def link(place, target):
    place.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(place))
    else:
        place.symlink_to(target)


def test_a_link_to_another_folder_is_refused(tmp_path):
    """On Linux nobody would look for a secret behind it. Only the providers, which Terraform links itself, are accepted."""
    code, other = tmp_path / "code", tmp_path / "other"
    other.mkdir()
    link(code / ".terraform" / "providers" / "aws", other)
    assert read_blocks(code) == []
    (other / "main.tf").write_text('provider "aws" {}\n')
    with pytest.raises(ScanError, match="aws is a link to another folder"):
        read_blocks(code)
    (other / "main.tf").unlink()
    link(code / "net", other)
    with pytest.raises(ScanError, match="net is a link to another folder"):
        read_blocks(code)


@pytest.mark.skipif(os.name == "nt", reason="Windows asks for a special right to make a symbolic link")
def test_a_link_that_stays_in_the_folder_is_accepted(tmp_path):
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "main.tf").write_text('resource "aws_vpc" "v" {}\n')
    link(tmp_path / "same", tmp_path / "net")
    assert len(read_blocks(tmp_path)) == 1


MODULES = [{"Key": "", "Source": "", "Dir": "."}, {"Key": "a", "Source": "./net", "Dir": "net"}, {"Key": "a.b", "Source": "../shared", "Dir": "shared"}]


@pytest.mark.parametrize("wrong", [
    [{**MODULES[1], "Dir": ".terraform/modules/a"}], [{**MODULES[1], "Dir": "../a"}], [{**MODULES[1], "dir": "../a"}], [MODULES[2]], [{"Key": "a"}], "x"])
def test_the_list_of_modules_may_not_be_changed(tmp_path, wrong):
    """Terraform finds the modules with this list, so a changed one would send it to code that nobody checked."""
    place = tmp_path / ".Terraform" / "modules" / "Modules.json"  # for Windows, this is the same name
    place.parent.mkdir(parents=True)
    place.write_text(json.dumps({"Modules": MODULES}))
    assert read_blocks(tmp_path) == []
    place.write_text(json.dumps({"Modules": wrong}))
    with pytest.raises(ScanError, match="modules.json in the folder .terraform is wrong"):
        read_blocks(tmp_path)


def test_a_folder_that_cannot_be_opened_is_an_error(tmp_path):
    """os.walk() calls this function. Without it, the folder is skipped and the scan says "passed"."""
    with pytest.raises(ScanError, match="cannot read the folder secret"):
        list(os.walk(tmp_path / "secret", onerror=unreadable))


def test_a_provider_program_in_the_code_is_refused(tmp_path):
    """"terraform init" installs it instead of the real one. The hash in the lock file can be changed in the same commit."""
    (tmp_path / "prod" / "terraform.d" / "plugins").mkdir(parents=True)
    with pytest.raises(ScanError, match="terraform.d can contain a provider"):
        check_code(tmp_path)


def test_code_in_the_working_folder_of_terraform_is_refused(tmp_path):
    (tmp_path / ".terraform" / "net").mkdir(parents=True)
    (tmp_path / ".terraform" / "net" / "main.tf").write_text('provider "aws" {\n  profile = "company"\n}\n')
    with pytest.raises(ScanError, match="main.tf is in the folder .terraform"):
        check_code(tmp_path)


def test_only_simple_texts_are_plain():
    assert plain('"./net"') == "./net"
    assert [plain(value) for value in (None, "var.x", '"${path.module}/x"', '"a" ')] == [None] * 4


PROVIDER = (ROOT / "lab" / "terraform" / "providers.tf").read_text("utf-8")


def test_the_lab_is_accepted():
    check_code(ROOT / "lab" / "terraform")


@pytest.mark.parametrize("text, why", [
    ('provider "aws" {\n  alias   = "real"\n  profile = "company"\n}', "may not set profile"),
    ('provider "aws" {\n  alias    = "x"\n  no_proxy = "amazonaws.com"\n}', "may not set no_proxy"),
    ('provider "aws" {\n  alias = "x"\n}', 'must use the fake keys "testing"'),
    ('provider "aws" {\n  access_key = "testing"\n  secret_key = "testing"\n  endpoints {\n    s3 = "https://example.com"\n  }\n}', "must use var.aws_endpoint"),
    ('provider "aws" {\n  access_key = "testing"\n  secret_key = "testing"\n}', "must use var.aws_endpoint"),
    ('provider "aws" {\n  assume_role {\n    role_arn = "x"\n  }\n}', "may not contain assume_role"),
    ('provider "azurerm" {}', 'provider "azurerm" is not known'),
    ('resource "terraform_data" "x" {\n  provisioner "local-exec" {\n    command = "x"\n  }\n}', "may not start a program"),
    ('removed {\n  from = aws_vpc.x\n  provisioner "local-exec" {\n    command = "x"\n  }\n}', "may not start a program"),
    ('data "external" "x" {\n  program = ["x"]\n}', "does not belong to the AWS provider"),
    ('data "terraform_remote_state" "x" {\n  backend = "s3"\n}', "does not belong to the AWS provider"),
    ('check "x" {\n  data "http" "y" {\n    url = "x"\n  }\n}', "does not belong to the AWS provider"),
    ('module "x" {\n  source = "terraform-aws-modules/vpc/aws"\n}', "does not come from a folder of this project"),
    ('module "x" {\n  source = "../../elsewhere"\n}', "is outside of code"),
    ('terraform {\n  cloud {\n    organization = "x"\n  }\n}', "the state must stay in the local file"),
    ('terraform {\n  backend "s3" {}\n}', "the state must stay in the local file"),
    ('terraform {\n  required_providers {\n    x = {\n      source = "a/b"\n    }\n  }\n}', 'the provider "x" is not known'),
    ('terraform {\n  required_providers {\n    aws = {\n      source = "evil/aws"\n    }\n  }\n}', 'the provider "aws" is not known'),
    ('action "aws_lambda_invoke" "x" {}', 'unknown block "action"'),
])
def test_code_that_could_leave_the_lab_is_refused(tmp_path, text, why):
    code = tmp_path / "code"
    code.mkdir()
    (code / "providers.tf").write_text(PROVIDER, "utf-8")
    check_code(code)
    (code / "sub").mkdir()
    for name in ("other.tf", "sub/other.tf"):  # a folder inside can be a module
        (code / name).write_text(text)
        with pytest.raises(DriftGuardError, match="REFUSED") as error:
            check_code(code)
        assert "other.tf:" in str(error.value) and why in str(error.value)
        (code / name).unlink()


def test_terraform_never_starts_with_such_code(settings, tmp_path, monkeypatch):
    class Lab(type(settings)):
        code = property(lambda self: tmp_path)
    (tmp_path / "other.tf").write_text('provider "aws" {\n  profile = "company"\n}')
    terraform = Terraform(Lab(data=settings.data, endpoint=settings.endpoint))
    monkeypatch.setattr(terraform, "_run", lambda *args, **more: pytest.fail("Terraform was started"))
    for command in (lambda: terraform.plan("normal"), terraform.destroy):
        with pytest.raises(DriftGuardError, match="REFUSED"):
            command()


GOOD = {"aws": {"full_name": "registry.terraform.io/hashicorp/aws", "expressions": {
    "access_key": {"constant_value": "testing"}, "secret_key": {"constant_value": "testing"}, "region": {"references": ["var.region"]},
    "endpoints": [{"ec2": {"references": ["var.aws_endpoint"]}, "s3": {"references": ["var.aws_endpoint"]}}]}},
    "terraform": {"full_name": "terraform.io/builtin/terraform"}}


@pytest.mark.parametrize("path, value, why", [
    ("profile", {"constant_value": "x"}, "is not the local one"), ("access_key", {"constant_value": "x"}, "does not use the fake keys"),
    ("secret_key", {}, "does not use the fake keys"), ("endpoints", [], "has another address"),
    ("endpoints", [{"s3": {"constant_value": "https://x"}}], "has another address")])
def test_the_plan_is_checked_again_before_it_is_applied(path, value, why):
    check_plan({"configuration": {"provider_config": GOOD, "root_module": {}}})
    bad = json.loads(json.dumps(GOOD))
    bad["aws"]["expressions"][path] = value
    with pytest.raises(DriftGuardError, match=why):
        check_plan({"configuration": {"provider_config": bad}})


def test_a_program_or_another_provider_in_the_plan():
    program = {"root_module": {"module_calls": {"net": {"module": {"resources": [{"address": "terraform_data.x", "provisioners": [{}]}]}}}}}
    with pytest.raises(DriftGuardError, match="terraform_data.x starts a program"):
        check_plan({"configuration": program})
    with pytest.raises(DriftGuardError, match="provider random is not the local one"):
        check_plan({"configuration": {"provider_config": {"random": {"full_name": "registry.terraform.io/hashicorp/random"}}}})
