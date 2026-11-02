from secure_pendrive.arrival import ArrivalCorrelation


def test_arrival_requires_both_signals_in_either_order():
    first = ArrivalCorrelation()
    assert first.service_event("arrival", 10) == ()
    assert first.volume_event("arrival", frozenset({"F"}), 11) == ("F",)
    assert first.service_event("arrival", 12) == ()
    assert first.volume_event("removal", frozenset({"F"}), 13) == ()
    assert first.volume_event("arrival", frozenset({"F"}), 14) == ("F",)

    second = ArrivalCorrelation()
    assert second.volume_event("arrival", frozenset({"F"}), 10) == ()
    assert second.service_event("arrival", 11) == ("F",)
    assert second.service_event("arrival", 12) == ()


def test_arrival_expires_and_removal_resets():
    events = ArrivalCorrelation()
    events.volume_event("arrival", frozenset({"F"}), 10)
    assert events.service_event("arrival", 26) == ()
    assert events.volume_event("arrival", frozenset({"F"}), 27) == ("F",)
    events.service_event("removal", 28)
    assert events.volume_event("arrival", frozenset({"F"}), 29) == ()
    assert events.service_event("arrival", 30) == ("F",)
