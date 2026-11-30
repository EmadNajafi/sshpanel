"""Switch banners that still use the first default text (with emoji) to the new plain default."""

from django.db import migrations


OLD_DEFAULT = (
    "👤 کاربر: {username}\n"
    "📌 وضعیت: {status}\n"
    "📅 انقضا: {expiry}\n"
    "⏳ روز باقی‌مانده: {days_left}\n"
    "📊 مصرف: {traffic_used} از {traffic_limit}\n"
    "🔌 حداکثر اتصال: {max_connections}\n"
)
NEW_DEFAULT = (
    "کاربر: {username}\n"
    "وضعیت: {status}\n"
    "انقضا: {expiry}\n"
    "روز باقی‌مانده: {days_left}\n"
    "مصرف: {traffic_used} از {traffic_limit}\n"
    "حداکثر اتصال: {max_connections}\n"
)


def forwards(apps, schema_editor):
    apps.get_model("accounts", "SshBanner").objects.filter(template=OLD_DEFAULT).update(template=NEW_DEFAULT)


def backwards(apps, schema_editor):
    apps.get_model("accounts", "SshBanner").objects.filter(template=NEW_DEFAULT).update(template=OLD_DEFAULT)


class Migration(migrations.Migration):
    dependencies = [("accounts", "0015_ssh_banner")]
    operations = [migrations.RunPython(forwards, backwards)]
