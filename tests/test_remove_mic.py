from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def test_challenge_response_discards_late_mic():
    spec = spec_from_file_location("remove_mic", Path(__file__).parents[1] / "nxc" / "modules" / "remove-mic.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)

    response = module.NXCModule.NoMICChallengeResponse("fixture-user", "fixture-password", b"12345678")
    response["MIC"] = b"1234567890123456"

    assert response.fields.get("MIC") is None
