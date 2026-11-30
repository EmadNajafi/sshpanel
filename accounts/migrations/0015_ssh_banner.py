from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("accounts", "0014_remove_telegram_bot")]

    operations = [
        migrations.CreateModel(
            name="SshBanner",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("enabled", models.BooleanField(default=False)),
                ("template", models.TextField(blank=True, default="")),
                ("language", models.CharField(choices=[("fa", "فارسی"), ("en", "English")], default="fa", max_length=2)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
        ),
    ]
