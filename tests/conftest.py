import pytest

from chatty import crypto


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    """Use the cheapest allowed scrypt cost so the suite stays fast.

    Tests that check the production cost set it back explicitly.
    """
    monkeypatch.setattr(crypto, "SCRYPT_N", crypto.SCRYPT_N_MIN)
