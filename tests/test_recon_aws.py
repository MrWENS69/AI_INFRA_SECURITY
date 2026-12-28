"""The AWS inventory, for what does not need the emulator."""
import types

from aisec.collectors.cloud.aws import AwsRecon


class Gone(Exception):
    pass


IAM = types.SimpleNamespace(exceptions=types.SimpleNamespace(NoSuchEntityException=Gone))


def test_a_role_deleted_during_the_inventory_does_not_stop_it(caplog):
    asked = []

    def read(name):
        asked.append(name)
        if name == "deleted" or (name == "lost-a-policy" and asked.count(name) == 1):
            raise Gone
        return {"statements": []}

    kept = AwsRecon._unless_deleted(IAM, "role", ["web", "deleted", "lost-a-policy"], read)
    assert list(kept) == ["web", "lost-a-policy"]
    assert asked == ["web", "deleted", "deleted", "lost-a-policy", "lost-a-policy"]
    assert [r.getMessage() for r in caplog.records] == ["role deleted was deleted while the inventory ran: left out"]
