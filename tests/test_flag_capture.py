from sentinel.flag_capture import extract_flag_captures, parse_flag_capture


def test_parse_flag_capture_accepts_exact_flag_read():
    capture = parse_flag_capture(
        "cat user.txt",
        "cfb6013a31bf775e78236aaee5dd80f9\n",
        host="10.129.160.190",
        username="nathan",
    )

    assert capture is not None
    assert capture["filename"] == "user.txt"
    assert capture["value"] == "cfb6013a31bf775e78236aaee5dd80f9"


def test_parse_flag_capture_rejects_broad_commands_and_non_flag_output():
    assert parse_flag_capture(
        "find / -name '*flag*'", "/sys/example/flags", host="10.0.0.1", username="user",
    ) is None
    assert parse_flag_capture(
        "cat user.txt", "ordinary text", host="10.0.0.1", username="user",
    ) is None


def test_extract_flag_captures_ignores_invalid_records():
    assert extract_flag_captures([
        {"kind": "flag_capture", "content": "not-json"},
        {"kind": "model_interpretation", "content": "{}"},
    ]) == []
