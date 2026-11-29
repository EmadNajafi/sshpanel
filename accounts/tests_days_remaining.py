"""Days left are whole calendar days in Tehran time, like ShahanPanel."""

from datetime import datetime, timedelta, timezone

from django.test import SimpleTestCase

from .models import LOCAL_TIMEZONE, days_remaining


def tehran(*args):
    return datetime(*args, tzinfo=LOCAL_TIMEZONE)


class DaysRemainingTests(SimpleTestCase):
    def test_imported_finish_date_counts_like_shahan(self):
        # Shahan finish date 2026-12-26 is imported as the end of that day.
        expires = tehran(2026, 12, 26, 23, 59, 59)
        self.assertEqual(days_remaining(expires, tehran(2026, 11, 29, 20, 10)), 27)
        self.assertEqual(days_remaining(expires, tehran(2026, 11, 29, 0, 5)), 27)

    def test_final_day_and_after_expiry(self):
        expires = tehran(2026, 12, 26, 23, 59, 59)
        self.assertEqual(days_remaining(expires, tehran(2026, 12, 26, 8, 0)), 0)
        self.assertEqual(days_remaining(expires, tehran(2026, 12, 27, 0, 0)), 0)

    def test_new_account_shows_its_validity(self):
        now = datetime(2026, 11, 29, 16, 40, tzinfo=timezone.utc)
        self.assertEqual(days_remaining(now + timedelta(days=30), now), 30)

    def test_midnight_expiry_ends_the_previous_day(self):
        self.assertEqual(days_remaining(tehran(2026, 12, 1, 0, 0), tehran(2026, 11, 29, 12, 0)), 1)

    def test_unlimited(self):
        self.assertIsNone(days_remaining(None, tehran(2026, 11, 29, 12, 0)))

    def test_uses_tehran_date_not_utc(self):
        # 22:00 UTC on Nov 28 is already Nov 29 in Tehran.
        now = datetime(2026, 11, 28, 22, 0, tzinfo=timezone.utc)
        self.assertEqual(days_remaining(tehran(2026, 11, 30, 23, 59, 59), now), 1)
