from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("accounts", "0012_api_tokens")]

    operations = [
        migrations.CreateModel(
            name="ClientConnection",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("host", models.CharField(blank=True, default="", max_length=253)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
        ),
    ]
