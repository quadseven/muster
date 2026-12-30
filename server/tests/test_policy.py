"""What one device is told to be, and what it must never be told.

The two tests that carry the security are
`a_credential_is_never_read_from_the_shared_scope` and
`one_devices_configuration_never_reaches_another`. The one that carries the
availability is `a_file_that_cannot_be_read_refuses_the_whole_answer`: a
half-answer here is indistinguishable from an operator having deleted a policy,
and the device acts on that difference by withdrawing what it was enforcing.
"""
from __future__ import annotations

import pathlib

import pytest

from muster import policy

A = "a" * 64
B = "b" * 64


@pytest.fixture()
def root(tmp_path):
    return tmp_path


def _shared(root, name: str):
    return root / f"{policy.KITH_SCOPE}.{name}"


def _own(root, key_id: str, name: str):
    return root / f"{key_id}.{name}"


# ---- the two that carry the security -------------------------------------


def test_a_credential_is_never_read_from_the_shared_scope(root):
    """`app-config` is the file that holds tokens, so it is never fleet-wide.

    An operator who writes `kith.app-config` has written a token every device
    in the estate would be handed, and nothing about the file name would have
    told them so. muster refuses to serve it at all rather than serving it
    widely, because the second is silent and the first is not.
    """
    _shared(root, "app-config").write_text(
        "set app.zippie.companion announceToken zk_live_7f3a91c4e08b46d2a5\n"
    )
    served = policy.Policies(root=root).for_device(A)

    assert "app-config" not in served.files
    assert "zk_live_7f3a91c4e08b46d2a5" not in repr(served.files)


def test_one_devices_configuration_never_reaches_another(root):
    """The whole point of authenticating the fetch with the certificate."""
    _own(root, A, "app-config").write_text(
        "set app.zippie.companion announceToken kitchen-token\n"
    )
    _own(root, B, "app-config").write_text(
        "set app.zippie.companion announceToken hallway-token\n"
    )
    policies = policy.Policies(root=root)

    assert "kitchen-token" in policies.for_device(A).files["app-config"]
    assert "hallway-token" not in repr(policies.for_device(A).files)
    assert "kitchen-token" not in repr(policies.for_device(B).files)


def test_a_file_that_cannot_be_read_refuses_the_whole_answer(root):
    """A HALF-ANSWER IS A POLICY WITHDRAWAL, which is why this raises.

    The agent treats a file absent from a successful fetch as "this device has
    no such policy" and takes what it was enforcing back off. So serving three
    files when four were configured, because one of them held a byte that is not
    UTF-8, would withdraw a restriction set because a file got corrupted. Same
    reasoning as the kith answering 503 rather than an empty roll.
    """
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _shared(root, "visible-apps").write_bytes(b"app.muster.agent\n\xff\xfe")

    with pytest.raises(policy.Unreadable):
        policy.Policies(root=root).for_device(A)


def test_a_wipe_pending_device_gets_the_wipe_file_even_with_no_policy_source(root):
    """The instruction that must reach a device before it is refused.

    Wipe-pending is the one state that deliberately does not depend on the
    policy directory. If it did, an absent Secret - the exact failure that is a
    503 everywhere else - would leave an administrator's erase request
    undelivered, while `_proven_device` continued to let the device in.
    """
    served = policy.Policies(root=None).for_device(A, wipe_pending=True)
    assert served.files == {policy.WIPE_FILE: policy.WIPE_COMMAND}


def test_a_wipe_file_is_never_read_from_the_shared_scope(root):
    """A wipe under `kith` scope is a fleet-wide factory reset one typo away."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _shared(root, policy.WIPE_FILE).write_text(policy.WIPE_COMMAND)

    served = policy.Policies(root=root).for_device(A)

    assert policy.WIPE_FILE not in served.files
    assert policy.WIPE_COMMAND not in served.files.values()


def test_a_wipe_file_is_never_read_from_a_role_scope(tmp_path):
    """A role says these devices are interchangeable, which is the wrong scope
    for an instruction that erases ONE device."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _role(tmp_path, "zippie", policy.WIPE_FILE).write_text(policy.WIPE_COMMAND)

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")

    assert policy.WIPE_FILE not in served.files


def test_a_device_scoped_wipe_file_is_ignored_unless_the_kith_marks_wipe_pending(root):
    """The source of truth is membership, not a Secret filename."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(root, A, policy.WIPE_FILE).write_text(policy.WIPE_COMMAND)

    served = policy.Policies(root=root).for_device(A)

    assert policy.WIPE_FILE not in served.files


def test_a_wipe_pending_device_does_not_wait_for_a_policy_directory(tmp_path):
    """A broken policy source must not make an erase request impossible."""
    served = policy.Policies(root=tmp_path).for_device(A, wipe_pending=True)
    assert served.files == {policy.WIPE_FILE: policy.WIPE_COMMAND}


# ---- what is served, and from where --------------------------------------


def test_an_empty_policy_directory_is_refused_and_not_served_as_nothing(root):
    """THE ONE THAT WOULD ACTUALLY HAVE HAPPENED.

    `muster-policy` is an OPTIONAL secret volume, and kubelet mounts an optional
    secret that does not exist as an EMPTY DIRECTORY. So a secret that was
    deleted, misnamed or never created is indistinguishable from a policy
    directory nobody has put anything in - and an empty answer is an
    authoritative instruction to every device in the estate to delete every file
    muster manages. One typo in a secret name would have withdrawn the fleet's
    configuration on its next boot.
    """
    with pytest.raises(policy.NoSource):
        policy.Policies(root=root).for_device(A)


def test_no_policy_directory_at_all_is_refused_too(tmp_path):
    """A muster that was never given a policy directory does not manage
    configuration. Saying "you have no policy" is a claim it cannot support, and
    the device acts on that claim by withdrawing."""
    with pytest.raises(policy.NoSource):
        policy.Policies(root=None).for_device(A)


def test_a_directory_of_only_unmanaged_files_is_refused(root):
    """A volume that mounted something is not a volume that mounted THIS. An
    editor backup or a stray README is not a policy, and counting it would put
    the empty-directory hole back with an extra step."""
    (root / "README").write_text("policy lives in the muster-policy secret")
    (root / "kith.restrictions.swp").write_text("junk")

    with pytest.raises(policy.NoSource):
        policy.Policies(root=root).for_device(A)


def test_one_empty_managed_file_is_a_source_and_withdraws_deliberately(root):
    """HOW AN OPERATOR SAYS "ASSERT NOTHING" ON PURPOSE, now that saying it by
    accident is refused. It is the vocabulary the agent already speaks: an
    absent file leaves the device alone, an empty one withdraws."""
    _shared(root, "restrictions").write_text("")

    served = policy.Policies(root=root).for_device(A)
    assert served.files == {"restrictions": ""}


def test_the_shared_scope_reaches_a_device_with_no_file_of_its_own(root):
    """This is what makes a policy change reach a fleet without a person."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    served = policy.Policies(root=root).for_device(A)
    assert served.files["restrictions"] == "DISALLOW_SAFE_BOOT\n"


def test_a_devices_own_file_replaces_the_shared_one_rather_than_merging(root):
    """MERGING WOULD BE A SECOND VOCABULARY NOBODY ASKED FOR.

    Two restriction files combined by muster means a device carrying a
    restriction that appears in neither file the operator was looking at, and
    no way to take it off with the device's own file. Replacement is the rule
    the agent's own reconcilers already follow.
    """
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\nDISALLOW_ADD_USER\n")
    _own(root, A, "restrictions").write_text("DISALLOW_ADD_USER\n")

    served = policy.Policies(root=root).for_device(A)
    assert served.files["restrictions"] == "DISALLOW_ADD_USER\n"


def test_telephony_is_served_from_the_shared_scope(root):
    """The kith file reaches every device with no file of its own."""
    _shared(root, "telephony").write_text("block-outgoing\n")
    served = policy.Policies(root=root).for_device(A)
    assert served.files["telephony"] == "block-outgoing\n"


def test_telephony_is_served_from_a_role_scope(tmp_path):
    """A role says what is different about a set of appliances."""
    _shared(tmp_path, "telephony").write_text("block-outgoing\n")
    _role(tmp_path, "zippie", "telephony").write_text("block-incoming\n")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert served.files["telephony"] == "block-incoming\n"


def test_a_device_scoped_telephony_file_replaces_the_role_and_kith(tmp_path):
    """Most specific scope wins, per file, just like restrictions."""
    _shared(tmp_path, "telephony").write_text("block-outgoing\n")
    _role(tmp_path, "zippie", "telephony").write_text("block-incoming\n")
    _own(tmp_path, A, "telephony").write_text("")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert served.files["telephony"] == ""


def test_telephony_falls_back_to_kith_when_the_role_names_nothing(tmp_path):
    """A role names what is different; it does not restate the fleet policy."""
    _shared(tmp_path, "telephony").write_text("block-outgoing\n")
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_ADD_USER\n")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert served.files["telephony"] == "block-outgoing\n"


def test_an_empty_file_is_served_as_empty_and_not_as_absent(root):
    """THE DISTINCTION THE WHOLE AGENT IS BUILT ON. An empty restrictions file
    means "withdraw everything"; no file at all means "nobody has configured
    this device". Collapsing them here would make it impossible to unlock one
    device that the kith-wide file restricts."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(root, A, "restrictions").write_text("")

    served = policy.Policies(root=root).for_device(A)
    assert served.files["restrictions"] == ""
    assert "restrictions" in served.files


def test_a_file_muster_does_not_manage_is_not_served(root):
    """The device writes what it is served into its own files directory, so the
    set of names that can travel is a closed vocabulary rather than whatever is
    in the policy directory. A stray editor backup must not become a file on a phone,
    and neither must a name somebody hoped the agent would grow."""
    # A real file too, or the source is empty and this refuses before it gets
    # as far as ignoring anything - see NoSource.
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _shared(root, "restrictions.swp").write_text("junk")
    _shared(root, "server-url").write_text("https://elsewhere.example")
    _own(root, A, "wallpaper.png").write_text("not a png either")

    served = policy.Policies(root=root).for_device(A)
    assert set(served.files) == {"restrictions"}


def test_a_key_id_that_is_not_one_is_refused_rather_than_looked_up(root):
    """`key_id` is a SHA-256 hexdigest by construction, so nothing that reaches
    this can contain a path separator. Checked anyway, at this module's own
    boundary: the day something else calls it, the guard is the difference
    between a lookup and an arbitrary read of the pod's filesystem."""
    for bad in ("../../etc", "", "A" * 64, "abc", "/" + "a" * 63):
        with pytest.raises(ValueError):
            policy.Policies(root=root).for_device(bad)


# ---- the revision --------------------------------------------------------


def test_the_revision_changes_when_the_content_does(root):
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    before = policy.Policies(root=root).for_device(A).revision

    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\nDISALLOW_ADD_USER\n")
    after = policy.Policies(root=root).for_device(A).revision

    assert before != after


def test_the_revision_is_the_same_for_the_same_content(root):
    """So a device can tell "policy changed" from "the pod restarted". A
    revision minted per read would have every device rewriting its own files on
    every boot and reporting a change that did not happen."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    assert (
        policy.Policies(root=root).for_device(A).revision
        == policy.Policies(root=root).for_device(A).revision
    )


def test_two_devices_with_the_same_content_share_a_revision(root):
    """A revision describes the CONFIGURATION, not the device. Mixing the
    key_id in would make "are these two devices on the same policy" a question
    nobody can answer by looking."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    policies = policy.Policies(root=root)
    assert policies.for_device(A).revision == policies.for_device(B).revision


def test_the_revision_is_not_the_configuration(root):
    """It is written to logs, and the configuration is not."""
    _own(root, A, "app-config").write_text(
        "set app.zippie.companion announceToken zk_live_7f3a91c4e08b46d2a5\n"
    )
    served = policy.Policies(root=root).for_device(A)
    assert "zk_live_7f3a91c4e08b46d2a5" not in served.revision


def test_the_configuration_never_prints_itself(root):
    """`Configuration` is logged, returned and put in an f-string by whatever
    handles it next. A data class prints every field, and one of those fields
    is a write token."""
    _own(root, A, "app-config").write_text(
        "set app.zippie.companion announceToken zk_live_7f3a91c4e08b46d2a5\n"
    )
    served = policy.Policies(root=root).for_device(A)

    for rendered in (str(served), repr(served), f"{served}"):
        assert "zk_live_7f3a91c4e08b46d2a5" not in rendered
    assert "app-config" in str(served), "the NAMES are what the log is for"


# ---- wiring --------------------------------------------------------------


def test_from_env_with_nothing_set_still_starts(monkeypatch):
    """A muster with no policy directory must COME UP - it just cannot answer a
    device about configuration. Refusing to start would stop every device in the
    estate renewing over a feature none of them had yesterday."""
    monkeypatch.delenv("MUSTER_POLICY_DIR", raising=False)
    source = policy.from_env()
    assert source.status()["readable"] is False
    with pytest.raises(policy.NoSource):
        source.for_device(A)


def test_from_env_pointed_at_a_directory_that_is_not_there_is_not_a_crash(
    monkeypatch, tmp_path
):
    """Same decision as the kith store: report it, do not refuse to start."""
    monkeypatch.setenv("MUSTER_POLICY_DIR", str(tmp_path / "nope"))
    source = policy.from_env()
    assert "nope" in source.status()["directory"]
    assert source.status()["readable"] is False
    with pytest.raises(policy.NoSource):
        source.for_device(A)


def test_status_counts_the_files_because_readable_cannot_tell_the_story(root):
    """`readable` IS TRUE FOR AN ABSENT OPTIONAL SECRET, because kubelet mounts
    one as an empty directory. The count is the field that distinguishes a live
    policy source from a secret somebody deleted, which is the whole reason
    /readyz reports this at all."""
    empty = policy.Policies(root=root).status()
    assert empty["readable"] is True, "a mount point exists, which proves nothing"
    assert empty["files"] == 0, "and this is what says so"

    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(root, A, "app-config").write_text("set app.example.thing k v\n")
    (root / "README").write_text("not policy")

    status = policy.Policies(root=root).status()
    assert status["files"] == 2, "only names muster manages are counted"
    assert status["directory"].endswith(str(root))


# ---- role scopes (muster#70) ---------------------------------------------
#
# "make it a zippie android so it does zippie config". A role sits between the
# device and the kith: one edit reaches every device with that role, and no
# others.


def _role(root, role, name):
    return root / f"role-{role}.{name}"


def test_a_role_file_reaches_a_device_with_that_role(tmp_path):
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_ADD_USER\n")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert served.files["restrictions"] == "DISALLOW_ADD_USER\n"


def test_a_device_with_no_role_never_sees_a_role_file(tmp_path):
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_ADD_USER\n")
    served = policy.Policies(root=tmp_path).for_device(A)
    assert served.files["restrictions"] == "DISALLOW_SAFE_BOOT\n"


def test_a_role_falls_back_to_the_kith_for_what_it_does_not_name(tmp_path):
    """A role says what is DIFFERENT about these devices, not everything about
    them. Requiring a role to restate the fleet's policy is how the two drift."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _shared(tmp_path, "visible-apps").write_text("app.muster.agent\n")
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_ADD_USER\n")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert served.files["restrictions"] == "DISALLOW_ADD_USER\n"
    assert served.files["visible-apps"] == "app.muster.agent\n"


def test_a_device_of_its_own_still_beats_its_role(tmp_path):
    """Most specific wins, and the device is the most specific thing there is."""
    _shared(tmp_path, "restrictions").write_text("kith\n")
    _role(tmp_path, "zippie", "restrictions").write_text("role\n")
    _own(tmp_path, A, "restrictions").write_text("device\n")
    assert policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "restrictions"
    ] == "device\n"


def test_a_role_MAY_carry_app_config_although_the_kith_may_not(tmp_path):
    """THE WHOLE POINT OF ROLES, and a security decision worth stating.

    `kith.app-config` is never read because that file holds write tokens and the
    kith is every device in the estate. A ROLE is narrower and is exactly the
    operator's intent: "make it a zippie android so it does zippie config"
    means the zippie token reaches the zippie androids.

    It is still a credential shared by every device carrying the role. That is
    the trade, made deliberately, and it is what a role is FOR.
    """
    _role(tmp_path, "zippie", "app-config").write_text(
        "set app.zippie.companion announceToken abc\n"
    )
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert "announceToken" in served.files["app-config"]


def test_the_kith_still_may_not_carry_app_config_even_beside_a_role(tmp_path):
    _shared(tmp_path, "app-config").write_text("set app.x y z\n")
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")
    assert "app-config" not in served.files


def test_router_uses_the_role_token_on_each_fetch(root, monkeypatch):
    events = []
    monkeypatch.setattr(
        policy.telemetry, "event", lambda msg, **fields: events.append((msg, fields))
    )
    router = (
        "set zippie.datapath key.current example\n"
        "set zippie.datapath key.previous old"
    )
    _own(root, A, "app-config").write_text(router)
    source = _role(root, "zippie", "app-config")
    phone = (
        "# set app.zippie.companion announceToken ignored\n"
        "set app.example.other announceToken unrelated\n"
        "set app.zippie.companion homeHost example.com\n"
        "  SET\tapp.zippie.companion  announceToken  first#two  words  \n"
    )
    source.write_text(phone)
    policies = policy.Policies(root=root)
    first = policies.for_device(A)
    assert first.files["app-config"] == (
        router + "\nset zippie.datapath console.token first#two  words\n"
    )
    assert policies.for_device(B, role="zippie").files["app-config"] == phone
    assert "first#two" not in repr(first)
    assert "first#two" not in repr(events)

    source.write_text("set app.zippie.companion announceToken replacement\n")
    second = policies.for_device(A)
    assert second.files["app-config"] == (
        router + "\nset zippie.datapath console.token replacement\n"
    )
    assert second.revision != first.revision
    assert _own(root, A, "app-config").read_text() == router


def test_blank_and_short_lines_do_not_hide_a_device_key(root):
    router = "\n \t\nset\nset zippie.datapath\nset zippie.datapath key.current example\n\n"
    _own(root, A, "app-config").write_text(router)
    _role(root, "zippie", "app-config").write_text(
        "\n \t\nset app.zippie.companion announceToken example\n"
    )
    answer = policy.Policies(root=root).for_device(A)
    assert answer.files["app-config"] == router + "set zippie.datapath console.token example\n"


def test_only_a_device_scoped_current_key_gets_the_console_token(root):
    _role(root, "zippie", "app-config").write_text(
        "set app.zippie.companion announceToken example\n"
    )
    role = "set zippie.datapath key.current example\n"
    _role(root, "other", "app-config").write_text(role)
    own = (
        "# set zippie.datapath key.current example\n"
        "set example.other key.current example\n"
        "set zippie.datapath key.previous old\n"
    )
    _own(root, A, "app-config").write_text(own)
    policies = policy.Policies(root=root)
    assert policies.for_device(A, role="other").files["app-config"] == own
    assert policies.for_device(B, role="other").files["app-config"] == role
    assert "app-config" not in policies.for_device(B).files


def test_missing_role_token_leaves_the_router_file_alone(root):
    router = "set zippie.datapath key.current example\n"
    _own(root, A, "app-config").write_text(router)
    other = "set app.zippie.companion announceToken unrelated\n"
    _shared(root, "app-config").write_text(other)
    _own(root, B, "app-config").write_text(other)
    policies = policy.Policies(root=root)
    assert policies.for_device(A).files["app-config"] == router
    _role(root, "zippie", "app-config").write_text(
        "set example.other announceToken unrelated\n"
    )
    assert policies.for_device(A).files["app-config"] == router


@pytest.mark.parametrize("assignment", [
    "set app.zippie.companion announceToken  ",
    "set-bool app.zippie.companion announceToken true",
    "set app.zippie.companion announceToken example\n"
    "set app.zippie.companion announceToken second",
    "set app.zippie.companion announceToken example\u2028set example.other k v",
])
def test_invalid_role_token_refuses_the_router_answer_without_values(root, assignment):
    _own(root, A, "app-config").write_text("set zippie.datapath key.current example\n")
    _role(root, "zippie", "app-config").write_text(assignment)
    with pytest.raises(policy.Unreadable, match="announceToken") as caught:
        policy.Policies(root=root).for_device(A)
    for value in ("example", "second", "true"):
        assert value not in str(caught.value)


def test_router_cannot_supply_a_second_console_token(root):
    _own(root, A, "app-config").write_text(
        "set zippie.datapath key.current example\n"
        "set zippie.datapath console.token handwritten\n"
    )
    _role(root, "zippie", "app-config").write_text(
        "set app.zippie.companion announceToken original\n"
    )
    with pytest.raises(policy.Unreadable, match="console.token") as caught:
        policy.Policies(root=root).for_device(A)
    assert "handwritten" not in str(caught.value)
    assert "original" not in str(caught.value)


def test_unreadable_role_source_only_blocks_devices_that_need_it(root):
    router = "set zippie.datapath key.current example\n"
    _own(root, A, "app-config").write_text(router)
    policies = policy.Policies(root=root)
    assert policies.for_device(A).files["app-config"] == router

    # The same source now has a directory entry but no readable target.
    _role(root, "zippie", "app-config").symlink_to(root / "missing")
    with pytest.raises(policy.Unreadable, match="could not be followed"):
        policies.for_device(A)
    assert "app-config" not in policies.for_device(B).files


def test_a_key_inside_a_phone_value_cannot_select_router_policy(root):
    _own(root, A, "app-config").write_text(
        "set example.other message example\u2028set zippie.datapath key.current example\n"
    )
    _role(root, "zippie", "app-config").write_text(
        "set app.zippie.companion announceToken example\n"
    )
    with pytest.raises(policy.Unreadable, match="line breaks"):
        policy.Policies(root=root).for_device(A)


def test_derived_router_file_still_has_a_size_limit(root, monkeypatch):
    router = "set zippie.datapath key.current example\n"
    _own(root, A, "app-config").write_text(router)
    _role(root, "zippie", "app-config").write_text(
        "set app.zippie.companion announceToken example\n"
    )
    monkeypatch.setattr(policy, "MAX_BYTES", 64)
    with pytest.raises(policy.Unreadable, match="size limit"):
        policy.Policies(root=root).for_device(A)


def test_two_roles_do_not_see_each_other(tmp_path):
    _role(tmp_path, "zippie", "restrictions").write_text("zippie\n")
    _role(tmp_path, "kiosk", "restrictions").write_text("kiosk\n")
    policies = policy.Policies(root=tmp_path)
    assert policies.for_device(A, role="zippie").files["restrictions"] == "zippie\n"
    assert policies.for_device(A, role="kiosk").files["restrictions"] == "kiosk\n"


def test_a_role_changes_the_revision(tmp_path):
    """Two devices on different policy are not on the same revision, and the
    revision is what an operator compares to answer "are these two the same"."""
    _shared(tmp_path, "restrictions").write_text("kith\n")
    _role(tmp_path, "zippie", "restrictions").write_text("zippie\n")
    policies = policy.Policies(root=tmp_path)
    assert policies.for_device(A).revision != policies.for_device(A, role="zippie").revision


def test_a_role_that_is_not_a_role_is_refused_rather_than_joined_to_a_path(tmp_path):
    """`policy.py` is the second door, not the first - enroll.mint refuses these
    too. Checked again here because the difference between a lookup and an
    arbitrary read of the pod's filesystem is not a property to leave resting on
    a function two modules away."""
    _shared(tmp_path, "restrictions").write_text("kith\n")
    policies = policy.Policies(root=tmp_path)
    for bad in ("../../etc", "has.dot", "has/slash", "UPPER", "trailing-"):
        with pytest.raises(ValueError):
            policies.for_device(A, role=bad)
    # Empty is NOT a bad role - it is the ordinary case, meaning "no role".
    assert policies.for_device(A, role="").files["restrictions"] == "kith\n"


def test_role_files_are_counted_as_policy(tmp_path):
    """`files_held` is what tells a live policy directory from a deleted secret,
    so a directory holding only role files must not read as empty."""
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    assert policy.Policies(root=tmp_path).files_held() == 1


def test_the_two_role_patterns_cannot_drift(tmp_path):
    """`enroll` and `policy` each refuse a bad role at their own door, which is
    this codebase's convention - `_KEY_ID` is duplicated here for the same
    reason, with the same comment.

    Duplication is the right call at a boundary and the wrong one to leave
    unguarded: if `mint` grew looser than this module, an operator would get a
    QR minted happily and a 500 from the pod holding the CA when the device
    fetched. If it grew tighter, a role already in the kith would stop
    resolving. Neither shows up until a handset is involved.
    """
    from muster import enroll

    assert policy._ROLE.pattern == enroll._ROLE.pattern


@pytest.mark.parametrize(
    "value",
    ["a" * 64 + "\n", "a" * 64 + "\r\n"],
)
def test_a_key_id_with_a_trailing_newline_is_refused(value):
    """Python's `$` matches BEFORE a trailing newline, so `^[0-9a-f]{64}$`
    accepted 64 hex characters plus "\\n" for as long as it existed.

    This is not hypothetical tidiness. `_KEY_ID`'s own comment says the
    difference between a lookup and an arbitrary read of the pod's filesystem
    is not a property to leave resting on a function two files away - and it
    was resting on `$`. A newline riding into a Kubernetes Secret key is a
    failure mode this fleet has been bitten by before.

    Deliberately asserts against a LITERAL, not against the sibling constant:
    the existing guard compares the two copies of the regex to each other, so
    it cannot see a defect that both copies share."""
    assert policy._KEY_ID.match(value) is None


@pytest.mark.parametrize("value", ["zippie\n", "zippie\r\n"])
def test_a_role_with_a_trailing_newline_is_refused(value):
    """Same `$`-vs-`\\Z` gap. A role becomes half of a Kubernetes Secret key
    (`role-<name>.app-config`), and a Secret key may hold only
    [-._a-zA-Z0-9] - so a newline that passes validation here is a write that
    fails much later, somewhere with far less context."""
    assert policy._ROLE.match(value) is None


# ---- install-apps merges across scopes (muster#109) ------------------------


KITH_APPS = (
    "install app.muster.agent agent-76.apk sha256 "
    "3f2a000000000000000000000000000000000000000000000000000000000000 version 76\n"
    "install app.zippie.companion zippie-0.1.0.apk sha256 "
    "9b1c000000000000000000000000000000000000000000000000000000000000 version 72\n"
)
ROLE_APPS = (
    "install app.muster.agent agent-77.apk sha256 "
    "7aa9000000000000000000000000000000000000000000000000000000000000 version 77\n"
)
DEVICE_APPS = (
    "install app.muster.agent agent-78.apk sha256 "
    "c41d000000000000000000000000000000000000000000000000000000000000 version 78\n"
)


def test_install_apps_merges_by_package_with_most_specific_scope_winning(tmp_path):
    """muster#109: the kith says "everyone runs agent 76" and the role pins
    agent 77. The role's file must REPLACE the agent line, not the whole
    file - the companion line from the kith has to survive, or "every device
    should run the current agent" cannot be expressed at the kith level."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(ROLE_APPS)

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert "agent-77.apk" in served, "the role's agent line wins for its package"
    assert "agent-76.apk" not in served, "the kith's agent line is shadowed"
    assert "zippie-0.1.0.apk" in served, "the kith's other packages survive"
    assert served.count("install app.muster.agent") == 1, (
        "one line per package: the agent refuses a file that names a package twice"
    )


def test_install_apps_device_scope_beats_role_and_kith(tmp_path):
    """Most specific wins, per package, all the way down."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(ROLE_APPS)
    _own(tmp_path, A, "install-apps").write_text(DEVICE_APPS)

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert "agent-78.apk" in served
    assert "agent-77.apk" not in served
    assert "agent-76.apk" not in served
    assert "zippie-0.1.0.apk" in served


def test_install_apps_with_no_role_file_is_served_unchanged(tmp_path):
    """No role, no merge: the kith file reaches the device exactly as written."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert served == KITH_APPS


def test_install_apps_keeps_comments_and_blank_lines(tmp_path):
    """The merge keys on `install <package>` lines; comments and blanks are
    not packages and pass through in scope order."""
    _shared(tmp_path, "install-apps").write_text(
        "# the fleet baseline\n" + KITH_APPS
    )
    _role(tmp_path, "zippie", "install-apps").write_text(
        "# zippie pins the agent\n" + ROLE_APPS
    )

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert "# the fleet baseline" in served
    assert "# zippie pins the agent" in served
    assert served.count("install app.muster.agent") == 1


def test_install_apps_malformed_lines_are_keyed_by_package_like_any_other(tmp_path):
    """Review on #118: `install <package>` is keyed whether or not the rest of
    the line parses. A malformed line from the WINNING scope reaches the device,
    which refuses it loudly rather than falling back to a broader scope; one in
    a broader scope that a more specific line shadows is dropped. Lines that are
    not `install <package>` at all pass through."""
    _shared(tmp_path, "install-apps").write_text(
        "install app.broken\nstray words here\n" + KITH_APPS
    )
    _role(tmp_path, "zippie", "install-apps").write_text(
        "install app.muster.agent muster-agent-9.apk sha256 " + "a" * 64 + " version 9\n"
    )

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    # Only one app.muster.agent line, and it is the role's (most specific).
    assert served.count("install app.muster.agent") == 1
    assert "muster-agent-9.apk" in served
    # The malformed line is the only line for its package, so it is kept and
    # the device will refuse it; a non-install line passes through untouched.
    assert "install app.broken" in served
    assert "stray words here" in served

    # And a malformed line in the MOST specific scope beats a good broader one:
    # the device is the one to refuse it.
    _role(tmp_path, "zippie", "install-apps").write_text("install app.muster.agent\n")
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]
    assert "install app.muster.agent\n" in served
    assert "agent-76.apk" not in served  # the broader scope's good line lost it


def test_install_apps_identical_lines_across_scopes_are_not_duplicated(tmp_path):
    """The same line in kith and role must reach the device once. Twice would
    be a duplicate package, which the agent refuses rather than dedupes."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(KITH_APPS)

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert served.count("install app.muster.agent") == 1
    assert served.count("install app.zippie.companion") == 1


def test_install_apps_absent_everywhere_is_absent_not_empty(tmp_path):
    """An absent file and an empty file mean different things to the agent;
    the merge must not conjure an empty install-apps out of nothing."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")

    assert "install-apps" not in served.files


def test_other_files_still_replace_rather_than_merge(tmp_path):
    """The merge is install-apps ONLY. Every other file keeps the per-file
    fallback the agent's own reconcilers already follow."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _role(tmp_path, "zippie", "restrictions").write_text("DISALLOW_ADD_USER\n")

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie")

    assert served.files["restrictions"] == "DISALLOW_ADD_USER\n"


def test_install_apps_treats_package_case_exactly_like_the_agent(tmp_path):
    """The agent keys its table by the raw package string (AppInstallPolicy.read),
    so `App.foo` and `app.foo` are two packages to it, not one. The merge must
    key the same way: normalizing case here would merge what the agent keeps
    apart, and the served file would no longer mean what the device reads."""
    _shared(tmp_path, "install-apps").write_text(
        "install app.foo a.apk sha256 "
        "3f2a000000000000000000000000000000000000000000000000000000000000 version 1\n"
    )
    _role(tmp_path, "zippie", "install-apps").write_text(
        "install App.foo b.apk sha256 "
        "9b1c000000000000000000000000000000000000000000000000000000000000 version 2\n"
    )

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert "a.apk" in served and "b.apk" in served, (
        "different case is a different package, like the agent reads it"
    )


def test_install_apps_keyword_is_case_insensitive_like_the_agent(tmp_path):
    """AppInstallPolicy.read lowercases the keyword before comparing, so
    `INSTALL` is an install line to the device - and therefore a package line
    to the merge, not a comment that slips past it."""
    _shared(tmp_path, "install-apps").write_text(
        "INSTALL app.foo a.apk sha256 "
        "3f2a000000000000000000000000000000000000000000000000000000000000 version 1\n"
    )
    _role(tmp_path, "zippie", "install-apps").write_text(
        "install app.foo b.apk sha256 "
        "9b1c000000000000000000000000000000000000000000000000000000000000 version 2\n"
    )

    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]

    assert served.count("app.foo") == 1, (
        "the kith's INSTALL line and the role's install line name one package"
    )
    assert "b.apk" in served, "the role's line wins for the package"


# ---- kith-level install-apps lines a more specific scope replaces (muster#181)


def test_shadowed_install_reports_a_role_override_with_both_lines(tmp_path):
    """muster#181: a role may override a kith-level package - it may not do it
    silently. The served file still carries the role's line (the override is
    the merge working), and the concern records which kith line lost and which
    line the device actually gets."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(ROLE_APPS)

    shadowed = policy.Policies(root=tmp_path).install_apps_shadowed(A, role="zippie")

    assert len(shadowed) == 1
    only = shadowed[0]
    assert only.package == "app.muster.agent"
    assert only.scope == "role"
    assert only.role == "zippie"
    assert only.shadowed_line == KITH_APPS.splitlines()[0]
    assert only.winner_line == ROLE_APPS.splitlines()[0]
    # The override still stands: it is loud, not forbidden.
    served = policy.Policies(root=tmp_path).for_device(A, role="zippie").files[
        "install-apps"
    ]
    assert "agent-77.apk" in served


def test_shadowed_install_reports_a_device_scope_override(tmp_path):
    """The device file is the most specific scope; its override is a concern
    too, named as this device's own file rather than a role's."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _own(tmp_path, A, "install-apps").write_text(DEVICE_APPS)

    shadowed = policy.Policies(root=tmp_path).install_apps_shadowed(A, role="zippie")

    assert len(shadowed) == 1
    only = shadowed[0]
    assert only.package == "app.muster.agent"
    assert only.scope == "device"
    assert only.role == ""
    assert only.winner_line == DEVICE_APPS.splitlines()[0]


def test_shadowed_install_names_each_shadowed_package_in_kith_order(tmp_path):
    """Two shadowed packages read in the order the kith file declares them,
    so the concern follows the file the operator wrote."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(
        "install app.muster.agent agent-77.apk sha256 "
        "7aa9000000000000000000000000000000000000000000000000000000000000 version 77\n"
        "install app.zippie.companion zippie-0.2.0.apk sha256 "
        "1c4d000000000000000000000000000000000000000000000000000000000000 version 73\n"
    )

    shadowed = policy.Policies(root=tmp_path).install_apps_shadowed(A, role="zippie")

    assert [s.package for s in shadowed] == [
        "app.muster.agent",
        "app.zippie.companion",
    ]


def test_identical_lines_across_scopes_are_no_concern(tmp_path):
    """The same line in kith and role reaches the device once; nothing changed
    for this device, so there is nothing to be loud about."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(KITH_APPS)

    assert policy.Policies(root=tmp_path).install_apps_shadowed(A, role="zippie") == []


def test_packages_no_more_specific_scope_names_are_no_concern(tmp_path):
    """A role that pins only its own packages leaves the kith's alone: no
    shadowing, and the kith's line still reaches the device (muster#181's
    fourth criterion - a robed device still gets the kith-level entry)."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _role(tmp_path, "zippie", "install-apps").write_text(
        "install app.zippie.only zippie-only-1.0.apk sha256 "
        "1c4d000000000000000000000000000000000000000000000000000000000000 version 1\n"
    )

    policies = policy.Policies(root=tmp_path)

    assert policies.install_apps_shadowed(A, role="zippie") == []
    served = policies.for_device(A, role="zippie").files["install-apps"]
    assert "agent-76.apk" in served, "the kith's entry still reaches a robed device"
    assert "zippie-only-1.0.apk" in served


def test_no_kith_install_apps_means_no_shadowing(tmp_path):
    """Shadowing is kith lines being replaced; with no kith file there is
    nothing to replace, even when a role names packages."""
    _role(tmp_path, "zippie", "install-apps").write_text(ROLE_APPS)

    assert policy.Policies(root=tmp_path).install_apps_shadowed(A, role="zippie") == []



# ---- the version a device is told to carry (muster#162) -------------------

_DIGEST = "3f2a" + "0" * 60


def test_expected_versions_reads_each_install_lines_versioncode():
    """The number drift is measured against is the one the device is told."""
    text = (
        "# the agent\n"
        f"install app.muster.agent agent.apk sha256 {_DIGEST} version 41\n"
        f"INSTALL app.example.companion c.apk sha256 {_DIGEST} version 72 "
        "replace-if-signer-differs\n"
    )

    assert policy.expected_versions(text) == {
        "app.muster.agent": 41,
        "app.example.companion": 72,
    }


@pytest.mark.parametrize("line", [
    f"install app.example.x x.apk sha256 {_DIGEST} version seventy",
    f"install app.example.x x.apk sha256 {_DIGEST} version -1",
    f"install app.example.x x.apk sha256 {_DIGEST} version 7\u00b2",
    f"install app.example.x x.apk sha256 {_DIGEST}",
    f"install app.example.x x.apk md5 {_DIGEST} version 72",
])
def test_a_line_muster_cannot_read_a_version_from_still_names_its_package(line):
    """None, not absent: dropping it would hide a package nobody can update."""
    assert policy.expected_versions(line + "\n") == {"app.example.x": None}


def test_lines_that_are_not_install_lines_set_no_expectation():
    assert policy.expected_versions("# nothing\n\nwallpaper w.png\n") == {}


# ---- the per-device wifi file (muster#195) --------------------------------

_WIFI = "ssid relay-net\nsecurity WPA\npassphrase pw-7f3a91c4e08b46d2a5\n"


def test_a_wifi_file_is_device_scope_only(root):
    """`kith.wifi` and `role-*.wifi` hold a passphrase for every device in a
    scope, so neither is ever served; only `<key_id>.wifi` is, and only to it."""
    _shared(root, "wifi").write_text(_WIFI.replace("relay-net", "everyone"))
    _role(root, "relay", "wifi").write_text(_WIFI.replace("relay-net", "the-role"))
    _own(root, A, "wifi").write_text(_WIFI)
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    policies = policy.Policies(root=root)

    assert policies.for_device(A, role="relay").files["wifi"] == _WIFI
    assert "wifi" not in policies.for_device(B, role="relay").files
    assert "wifi" not in policies.for_device(B).files
    assert "wifi" not in policy.ROLE_FILES
    assert "wifi" not in policy.SHARED_FILES


def test_a_directory_holding_only_a_shared_wifi_file_is_not_a_live_source(root):
    _shared(root, "wifi").write_text(_WIFI)
    policies = policy.Policies(root=root)

    assert policies.files_held() == 0
    with pytest.raises(policy.NoSource):
        policies.for_device(A)


def test_shadowing_cannot_be_answered_from_a_directory_holding_nothing(root):
    """`install_apps_shadowed` refused a missing directory and then answered
    `[]` from an empty one - so a deleted policy secret read as "nothing is
    shadowed" on the same roll entry whose drift said "muster cannot say"."""
    policies = policy.Policies(root=root)

    assert policies.files_held() == 0
    with pytest.raises(policy.NoSource):
        policies.install_apps_shadowed(A, role="")


def test_a_wifi_file_that_does_not_parse_is_not_served_but_the_rest_is(root):
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(root, A, "wifi").write_text("ssid relay-net\nsecurity WPA\n")  # no passphrase
    served = policy.Policies(root=root).for_device(A)

    assert "wifi" not in served.files
    assert "restrictions" in served.files


def test_a_wifi_file_that_is_not_utf8_is_not_served_but_the_rest_is(root):
    """Unreadable wifi is unparsable, not Unreadable: no 503 for the whole config."""
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(root, A, "wifi").write_bytes(b"ssid relay-net\npassphrase \xff\xfe\n")
    served = policy.Policies(root=root).for_device(A)

    assert "wifi" not in served.files
    assert "restrictions" in served.files


def test_a_wifi_file_past_the_size_cap_is_not_served_but_the_rest_is(root):
    _shared(root, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(root, A, "wifi").write_text(_WIFI + "#" + "x" * policy.MAX_BYTES)

    served = policy.Policies(root=root).for_device(A)

    assert served.files.keys() == {"restrictions"}


def test_a_malformed_wifi_log_event_never_carries_the_passphrase(root, monkeypatch):
    secret = "pw-SECRET-c0ffee-9d1"
    events = []
    monkeypatch.setattr(
        policy.telemetry, "event", lambda msg, **f: events.append((msg, f))
    )
    # The passphrase sits on a line with a wrong key, so the parser rejects it.
    _own(root, A, "wifi").write_text(f"ssid relay-net\nsecurity WPA\npasspharse {secret}\n")
    policy.Policies(root=root).for_device(A)

    assert events
    for msg, fields in events:
        blob = repr((msg, fields))
        assert secret not in blob


def test_an_omitted_wifi_security_defaults_to_wpa():
    network = policy.WifiNetwork.parse("ssid relay-net\npassphrase pw-x\n")
    assert network.security == "WPA"


@pytest.mark.parametrize(
    "text",
    ["", "security WPA\npassphrase x\n", "ssid a\nsecurity WPA3\npassphrase x\n",
     "ssid a\nssid b\npassphrase x\n", "ssid a\nmystery 1\npassphrase x\n",
     "ssid " + "a" * 33 + "\npassphrase x\n"],
)
def test_a_malformed_wifi_file_is_refused_by_the_parser(text):
    with pytest.raises(policy.BadWifi):
        policy.WifiNetwork.parse(text)


def test_an_open_network_needs_no_passphrase():
    network = policy.WifiNetwork.parse("ssid guest\nsecurity NONE\n")
    assert (network.ssid, network.security, network.passphrase) == ("guest", "NONE", "")


# ---- muster#230: the policy source audit ---------------------------------


def test_a_package_named_twice_in_one_scope_reaches_the_agent_twice(tmp_path):
    """Item 1. The agent refuses a file naming one package twice, because two
    lines for one package is an unfinished edit. A server that picked the
    first line before the agent saw the file would install software nobody
    chose, so a duplicate within the winning scope passes through untouched."""
    twice = KITH_APPS + ROLE_APPS
    _shared(tmp_path, "install-apps").write_text(twice)

    served = policy.Policies(root=tmp_path).for_device(A).files["install-apps"]

    assert served == twice
    assert served.count("install app.muster.agent") == 2


def test_a_duplicate_in_a_shadowed_scope_is_still_replaced_by_the_winner(tmp_path):
    """Item 1, the other half: duplicates the device file replaces are not the
    device's file, so only the winning scope's lines for a package travel."""
    _shared(tmp_path, "install-apps").write_text(KITH_APPS + ROLE_APPS)
    _own(tmp_path, A, "install-apps").write_text(DEVICE_APPS)

    served = policy.Policies(root=tmp_path).for_device(A).files["install-apps"]

    assert served.count("install app.muster.agent") == 1
    assert "agent-78.apk" in served


@pytest.mark.parametrize(
    "name",
    ["old.restrictions", "kith-old.restrictions", "role-.restrictions",
     "role-UPPER.visible-apps", "abc.wallpaper", "A" * 64 + ".restrictions"],
)
def test_a_file_outside_every_scope_is_not_a_live_source(tmp_path, name):
    """Item 2. An operator who renames `kith.restrictions` to disable it has
    not written an instruction to withdraw every restriction; counting the
    renamed file as a source would serve every device an authoritative `{}`."""
    (tmp_path / name).write_text("DISALLOW_SAFE_BOOT\n")
    policies = policy.Policies(root=tmp_path)

    assert policies.files_held() == 0
    with pytest.raises(policy.NoSource):
        policies.for_device(A)


def test_every_real_scope_still_counts_as_a_source(tmp_path):
    _shared(tmp_path, "restrictions").write_text("")
    _role(tmp_path, "zippie", "visible-apps").write_text("")
    _own(tmp_path, A, "app-config").write_text("")

    assert policy.Policies(root=tmp_path).files_held() == 3


@pytest.mark.parametrize("scope", ["device", "role", "kith"])
def test_a_dangling_symlink_is_unreadable_not_absent(tmp_path, scope):
    """Item 3. `is_file()` is False for a link to nowhere, so a corrupted
    per-device override silently became the broader scope's policy. On a
    Secret volume every file is a link through `..data`, and a half-swapped
    mount must refuse rather than serve something smaller."""
    _shared(tmp_path, "telephony").write_text("block-outgoing\n")
    _shared(tmp_path, "visible-apps").write_text("app.muster.agent\n")
    link = {
        "device": _own(tmp_path, A, "visible-apps"),
        "role": _role(tmp_path, "zippie", "visible-apps"),
        "kith": _shared(tmp_path, "restrictions"),
    }[scope]
    link.symlink_to(tmp_path / "..data" / link.name)

    with pytest.raises(policy.Unreadable):
        policy.Policies(root=tmp_path).for_device(A, role="zippie")


def test_a_looping_symlink_is_unreadable_not_absent(tmp_path):
    _shared(tmp_path, "visible-apps").write_text("app.muster.agent\n")
    link = _own(tmp_path, A, "visible-apps")
    link.symlink_to(link)

    with pytest.raises(policy.Unreadable):
        policy.Policies(root=tmp_path).for_device(A)


def test_a_dangling_install_apps_link_is_unreadable_not_absent(tmp_path):
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    _own(tmp_path, A, "install-apps").symlink_to(tmp_path / "gone")

    with pytest.raises(policy.Unreadable):
        policy.Policies(root=tmp_path).for_device(A)


def test_a_working_symlink_is_still_served(tmp_path):
    """The Secret volume's ordinary shape must keep working."""
    (tmp_path / "..data").mkdir()
    target = tmp_path / "..data" / "kith.restrictions"
    target.write_text("DISALLOW_SAFE_BOOT\n")
    _shared(tmp_path, "restrictions").symlink_to(target)

    served = policy.Policies(root=tmp_path).for_device(A)

    assert served.files["restrictions"] == "DISALLOW_SAFE_BOOT\n"


def test_a_policy_file_past_the_size_cap_is_unreadable(tmp_path):
    """Item 4. `/v1/device/config` must not be unbounded, and the roll re-reads
    every device's policy, so an oversized file refuses like a bad byte."""
    _shared(tmp_path, "restrictions").write_text("x" * (policy.MAX_BYTES + 1))

    with pytest.raises(policy.Unreadable):
        policy.Policies(root=tmp_path).for_device(A)


def test_a_policy_file_at_the_size_cap_is_served(tmp_path):
    _shared(tmp_path, "restrictions").write_text("x" * policy.MAX_BYTES)

    served = policy.Policies(root=tmp_path).for_device(A)

    assert len(served.files["restrictions"]) == policy.MAX_BYTES


def test_a_stored_role_that_no_longer_matches_is_unreadable(tmp_path):
    """Item 5. A hand-edited kith row or a tightened role pattern reached
    `/v1/device/config`, `_drift` and `_policy_concerns` as a ValueError, which
    none of them catch: a 500. As Unreadable it is the 503 and the
    `known: false` every other unreadable policy already answers."""
    _shared(tmp_path, "restrictions").write_text("kith\n")
    policies = policy.Policies(root=tmp_path)

    with pytest.raises(policy.Unreadable):
        policies.for_device(A, role="Not.A.Role")
    with pytest.raises(policy.Unreadable):
        policies.install_apps_shadowed(A, role="Not.A.Role")


def test_wifi_network_has_no_unused_qr_projection():
    """Item 6. `provision_qr` builds its payload from its own arguments, so a
    method claiming the QR and the policy file share one description was a
    promise nothing kept."""
    assert not hasattr(policy.WifiNetwork, "qr_fields")


# ---- the Private DNS file (muster#262) ------------------------------------


def test_private_dns_is_served_at_every_scope_and_the_nearest_wins(tmp_path):
    """A hostname is not a credential: the kith, a role or one device may name
    the resolver, and the device's own file beats its role's, which beats the
    kith's, as for telephony."""
    _shared(tmp_path, "private-dns").write_text("host kith.provider.example\n")
    _role(tmp_path, "relay", "private-dns").write_text("host role.provider.example\n")
    _own(tmp_path, A, "private-dns").write_text("off\n")
    policies = policy.Policies(root=tmp_path)

    assert policies.for_device(A, role="relay").files["private-dns"] == "off\n"
    assert policies.for_device(B, role="relay").files["private-dns"] == "host role.provider.example\n"
    assert policies.for_device(B).files["private-dns"] == "host kith.provider.example\n"
    assert "private-dns" in policy.ROLE_FILES
    assert "private-dns" in policy.SHARED_FILES


# ---- short-circuiting directory emptiness checks -------------------------


def test_for_device_and_install_apps_shadowed_short_circuit_directory_scan(
    tmp_path, monkeypatch
):
    """`for_device` and `install_apps_shadowed` only need to know whether the
    directory holds at least one managed file, so they stop iterating `iterdir`
    on the first managed entry while `files_held` and `status` still return the
    exact count."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _shared(tmp_path, "install-apps").write_text(KITH_APPS)
    for index in range(18):
        key_id = f"{index:064x}"
        _own(tmp_path, key_id, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")

    visited = 0
    real_iterdir = pathlib.Path.iterdir

    def counting_iterdir(self):
        nonlocal visited
        for entry in real_iterdir(self):
            if self == tmp_path:
                visited += 1
            yield entry

    monkeypatch.setattr(pathlib.Path, "iterdir", counting_iterdir)
    policies = policy.Policies(root=tmp_path)

    served = policies.for_device(A)
    assert served.files["restrictions"] == "DISALLOW_SAFE_BOOT\n"
    assert visited == 1

    visited = 0
    assert policies.install_apps_shadowed(A, role="") == []
    assert visited == 1

    visited = 0
    assert policies.files_held() == 20
    assert visited == 20

    visited = 0
    assert policies.status()["files"] == 20
    assert visited == 20


def test_stray_only_directory_still_refuses_with_no_source(tmp_path):
    """Directories containing only non-managed files or subdirectories still
    scan all entries and raise NoSource for both check-in and shadowing."""
    (tmp_path / "old.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _shared(tmp_path, "wipe").write_text("wipe\n")
    _shared(tmp_path, "reboot").write_text("reboot\n")
    _shared(tmp_path, "wifi").write_text(_WIFI)
    _role(tmp_path, "relay", "wifi").write_text(_WIFI)
    (tmp_path / "kith.restrictions").mkdir()
    policies = policy.Policies(root=tmp_path)

    assert policies.files_held() == 0
    with pytest.raises(policy.NoSource):
        policies.for_device(A)
    with pytest.raises(policy.NoSource):
        policies.install_apps_shadowed(A, role="")


def test_unreadable_directory_refuses_with_no_source(tmp_path, monkeypatch):
    """An OSError while listing the policy directory is treated the same as an
    empty directory: files_held returns 0 and callers raise NoSource."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    real_iterdir = pathlib.Path.iterdir

    def failing_iterdir(self):
        if self == tmp_path:
            raise PermissionError("permission denied")
        return real_iterdir(self)

    monkeypatch.setattr(pathlib.Path, "iterdir", failing_iterdir)
    policies = policy.Policies(root=tmp_path)

    assert policies.files_held() == 0
    with pytest.raises(policy.NoSource):
        policies.for_device(A)
    with pytest.raises(policy.NoSource):
        policies.install_apps_shadowed(A, role="")


def test_files_held_counts_only_managed_files_across_mixed_entries(tmp_path):
    """Mixed managed and stray entries still produce the exact managed count."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _role(tmp_path, "relay", "visible-apps").write_text("app.muster.agent\n")
    _own(tmp_path, A, "app-config").write_text("set app.example key val\n")
    _own(tmp_path, A, "wifi").write_text(_WIFI)

    (tmp_path / "old.restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    (tmp_path / "nodot").write_text("ignored\n")
    (tmp_path / "kith.restrictions.bak").write_text("ignored\n")
    _shared(tmp_path, "wipe").write_text("wipe\n")
    _shared(tmp_path, "reboot").write_text("reboot\n")
    _own(tmp_path, A, "wipe").write_text("wipe\n")
    _own(tmp_path, A, "reboot").write_text("reboot\n")
    _shared(tmp_path, "wifi").write_text(_WIFI)
    _role(tmp_path, "relay", "wifi").write_text(_WIFI)
    (tmp_path / "kith.telephony").mkdir()

    policies = policy.Policies(root=tmp_path)

    assert policies.files_held() == 4
    assert policies.status()["files"] == 4


def test_expected_versions_returns_none_for_oversized_digit_string():
    """A >4300-digit version code must not raise ValueError from int()."""
    digest = "a" * 64
    huge = "9" * 4301
    text = (
        f"install app.example.huge huge.apk sha256 {digest} version {huge}\n"
        f"install app.example.ok ok.apk sha256 {digest} version 42\n"
    )

    assert policy.expected_versions(text) == {
        "app.example.huge": None,
        "app.example.ok": 42,
    }


def test_kith_detail_route_handles_oversized_version_code_without_500(tmp_path):
    """GET /v1/kith/{key_id} marks oversized version codes unreadable instead of 500."""
    import datetime as dt
    from fastapi.testclient import TestClient
    from muster import console, kith as kith_store
    from muster.api import State, create_app
    from muster.ca import Authority
    from muster.enroll import Enrollment
    from tests.conftest import FakeProvider

    now = dt.datetime(2026, 8, 19, 12, 0, tzinfo=dt.timezone.utc)
    digest = "a" * 64
    huge = "9" * 4301
    _shared(tmp_path, "install-apps").write_text(
        f"install app.example.huge huge.apk sha256 {digest} version {huge}\n"
    )
    provider = FakeProvider()
    kith = kith_store.Kith(kith_store.MemoryRecords(), clock=lambda: now)
    kith.issued(
        kith_store.Device(
            key_id=A,
            fingerprint="AAAA-AAAA",
            name="pixel",
            first_seen=now,
            last_seen=now,
        ),
        kith_store.Certificate(
            serial="1A",
            request_id="req-1",
            not_before=now - dt.timedelta(days=1),
            not_after=now + dt.timedelta(days=89),
            issued_at=now,
            certificate_pem="pem",
        ),
    )
    kith.flush()
    kith.reported(
        A,
        steps=(),
        packages=(kith_store.PackageReport("app.example.huge", 1),),
    )
    state = State(
        enrollment=Enrollment(clock=lambda: now.timestamp()),
        authority=Authority.create("muster test CA", clock=lambda: now - dt.timedelta(days=1)),
        kith=kith,
        policies=policy.Policies(root=tmp_path),
        sign_in=provider.sign_in(),
    )
    with TestClient(create_app(state)) as client:
        response = client.get(
            f"/v1/kith/{A}",
            cookies={console.SESSION_COOKIE: provider.id_token()},
        )

    assert response.status_code == 200
    assert response.json()["drift"] == {
        "known": True,
        "drifted": 1,
        "packages": [
            {
                "package": "app.example.huge",
                "expected_version_code": None,
                "installed_version_code": 1,
                "state": "unreadable",
            }
        ],
    }


def test_files_held_and_for_device_ignore_per_entry_oserror_symlinks(
    tmp_path, monkeypatch
):
    """An unreadable or looping entry must not abort scanning valid policy files."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    _own(tmp_path, B, "visible-apps").symlink_to(_own(tmp_path, B, "visible-apps"))
    denied = _own(tmp_path, B, "telephony")
    denied.write_text("allow\n")
    real_is_file = pathlib.Path.is_file

    def guarded_is_file(self, *args, **kwargs):
        if self == denied:
            raise PermissionError("permission denied")
        return real_is_file(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "is_file", guarded_is_file)
    policies = policy.Policies(root=tmp_path)

    assert policies.files_held() == 1
    assert policies.for_device(A).files == {"restrictions": "DISALLOW_SAFE_BOOT\n"}


def test_wifi_text_logs_shared_refusal_on_unreadable_shared_symlink(
    tmp_path, monkeypatch
):
    """An unreadable shared wifi symlink still logs refusal without raising 500."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    shared_wifi = _shared(tmp_path, "wifi")
    shared_wifi.write_text(_WIFI)
    real_is_file = pathlib.Path.is_file
    events = []

    def guarded_is_file(self, *args, **kwargs):
        if self == shared_wifi:
            raise PermissionError("permission denied")
        return real_is_file(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "is_file", guarded_is_file)
    monkeypatch.setattr(
        policy.telemetry, "event", lambda message, **fields: events.append((message, fields))
    )

    served = policy.Policies(root=tmp_path).for_device(A)

    assert served.files == {"restrictions": "DISALLOW_SAFE_BOOT\n"}
    assert events == [
        (
            "muster refuses a shared wifi file: it holds a passphrase "
            "and is served to one device only",
            {"key_id": A, "refused_file": "kith.wifi"},
        )
    ]


def test_wifi_text_logs_parse_failure_on_unreadable_device_wifi(
    tmp_path, monkeypatch
):
    """An unreadable device wifi file logs the fixed parse failure and returns None."""
    _shared(tmp_path, "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    own_wifi = _own(tmp_path, A, "wifi")
    own_wifi.write_text(_WIFI)
    real_is_file = pathlib.Path.is_file
    events = []

    def guarded_is_file(self, *args, **kwargs):
        if self == own_wifi:
            raise PermissionError("permission denied")
        return real_is_file(self, *args, **kwargs)

    monkeypatch.setattr(pathlib.Path, "is_file", guarded_is_file)
    monkeypatch.setattr(
        policy.telemetry, "event", lambda message, **fields: events.append((message, fields))
    )

    served = policy.Policies(root=tmp_path).for_device(A)

    assert served.files == {"restrictions": "DISALLOW_SAFE_BOOT\n"}
    assert events == [
        (
            "muster will not serve a wifi file it cannot parse",
            {
                "key_id": A,
                "reason": "the file could not be read as UTF-8 within the policy size limit",
            },
        )
    ]



# ---- the install directory -------------------------------------------------

APP = "app.example.companion"


def _line(version: int, package: str = APP, extra: str = "") -> str:
    return f"install {package} app-{version}.apk sha256 {'1' * 64} version {version}{extra}\n"


@pytest.fixture()
def installs(tmp_path):
    """The policy directory and the install directory, as two mounts."""
    (tmp_path / "policy").mkdir()
    (tmp_path / "installs").mkdir()
    _shared(tmp_path / "policy", "restrictions").write_text("DISALLOW_SAFE_BOOT\n")
    return tmp_path


def _both(installs, **more) -> policy.Policies:
    return policy.Policies(
        root=installs / "policy", install_root=installs / "installs", **more
    )


def test_the_install_directory_speaks_for_one_device_and_wins_over_the_kith(installs):
    _shared(installs / "policy", "install-apps").write_text(
        _line(5) + _line(9, "app.muster.agent")
    )
    _own(installs / "installs", A, "install-apps").write_text(_line(7))
    source = _both(installs)

    assert source.for_device(A).files["install-apps"] == (
        _line(9, "app.muster.agent") + _line(7)
    )
    assert source.for_device(B).files["install-apps"] == (
        _line(5) + _line(9, "app.muster.agent")
    )
    (shadowed,) = source.install_apps_shadowed(A, "")
    assert (shadowed.scope, shadowed.winner_line) == ("device", _line(7).strip())


def test_other_install_lines_of_the_device_are_still_served(installs):
    _own(installs / "policy", A, "install-apps").write_text(_line(3, "app.example.other"))
    _own(installs / "installs", A, "install-apps").write_text(_line(7))
    assert _both(installs).for_device(A).files["install-apps"] == (
        _line(3, "app.example.other") + _line(7)
    )


@pytest.mark.parametrize("old", [5, 7, 9], ids=["older", "equal", "newer"])
def test_a_line_in_both_places_refuses_the_device_and_no_other(installs, old):
    """AN OLD LINE MUST NOT WIN SILENTLY, and neither may a new one."""
    _own(installs / "policy", A, "install-apps").write_text(_line(old))
    _own(installs / "installs", A, "install-apps").write_text(_line(7))
    source = _both(installs)

    for ask in (source.for_device, lambda key: source.install_apps_shadowed(key, "")):
        with pytest.raises(policy.InstallConflict) as refused:
            ask(A)
        assert APP in str(refused.value)
        assert A not in str(refused.value)
    assert source.for_device(B).files["restrictions"] == "DISALLOW_SAFE_BOOT\n"
    # Nothing about builds may stand between a wipe and its device.
    assert policy.WIPE_FILE in source.for_device(A, wipe_pending=True).files


@pytest.mark.parametrize(
    "text",
    [
        _line(7, "app.example.other"),
        _line(7, extra=" replace-if-signer-differs"),
        _line(7) + "uninstall app.example.companion\n",
        f"install {APP} ../secret sha256 {'1' * 64} version 7\n",
        f"install {APP} app.apk version 7\n",
        "  " + _line(7),
    ],
    ids=["package", "replace", "verb", "path", "no-digest", "indented"],
)
def test_the_install_directory_can_only_move_a_version_of_a_named_package(
    installs, text
):
    _own(installs / "installs", A, "install-apps").write_text(text)
    source = _both(installs, install_packages=frozenset({APP}))
    with pytest.raises(policy.InstallConflict):
        source.for_device(A)


def test_the_install_directory_cannot_set_anything_else(installs, monkeypatch):
    """Every other name in it is refused and logged: a setting, a wider scope."""
    events = []
    monkeypatch.setattr(
        policy.telemetry, "event", lambda message, **fields: events.append(fields)
    )
    (installs / "installs" / "..data").mkdir()
    for name in (f"{A}.restrictions", f"{A}.app-config", "kith.install-apps", "role-x.install-apps"):
        (installs / "installs" / name).write_text(_line(7))
    served = _both(installs).for_device(A, role="x")
    assert served.files == {"restrictions": "DISALLOW_SAFE_BOOT\n"}
    assert events[0]["refused_files"] == sorted(
        [f"{A}.restrictions", f"{A}.app-config", "kith.install-apps", "role-x.install-apps"]
    )


def test_an_install_directory_does_not_make_up_for_a_missing_policy(installs):
    _shared(installs / "policy", "restrictions").unlink()
    _own(installs / "installs", A, "install-apps").write_text(_line(7))
    with pytest.raises(policy.NoSource):
        _both(installs).for_device(A)


def test_from_env_reads_the_install_directory(installs, monkeypatch):
    monkeypatch.setenv("MUSTER_POLICY_DIR", str(installs / "policy"))
    monkeypatch.delenv("MUSTER_INSTALL_DIR", raising=False)
    assert "install_files" not in policy.from_env().status()

    _own(installs / "installs", A, "install-apps").write_text(_line(7))
    monkeypatch.setenv("MUSTER_INSTALL_DIR", str(installs / "installs"))
    monkeypatch.setenv("MUSTER_INSTALL_PACKAGES", f"{APP} app.example.other")
    source = policy.from_env()
    assert source.install_packages == {APP, "app.example.other"}
    assert source.status()["install_files"] == 1
    assert source.device_files(A) == [f"{A}.install-apps"]


def test_an_install_directory_that_is_not_there_refuses(installs, monkeypatch):
    """Without it muster cannot tell which build a device should carry."""
    monkeypatch.setenv("MUSTER_POLICY_DIR", str(installs / "policy"))
    monkeypatch.setenv("MUSTER_INSTALL_DIR", str(installs / "nope"))
    source = policy.from_env()
    assert source.status()["install_files"] == 0
    with pytest.raises(policy.Unreadable):
        source.for_device(A)
