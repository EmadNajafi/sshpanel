from django.db import migrations


class Migration(migrations.Migration):
    """The built-in Telegram bot was removed; integrations use the REST API instead.

    AuditEvent.telegram_user_id stays so past bot actions remain in the audit log.
    """

    dependencies = [("accounts", "0013_client_connection")]

    operations = [
        migrations.DeleteModel(name="TelegramBotConfig"),
    ]
