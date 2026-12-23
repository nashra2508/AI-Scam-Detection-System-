
from analyzer import analyze


def test_empty_input():
    result = analyze()

    assert result["error"] is not None


def test_unsupported_image():
    result = analyze(image_bytes=b"invalid image")

    assert result["error"] is not None


def test_result_structure():
    result = analyze()

    assert set(result.keys()) == {
        "verdict",
        "score",
        "red_flags",
        "advice",
        "error"
    }
