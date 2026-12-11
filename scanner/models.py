from django.db import models
class ScanResult(models.Model):
    scan_type = models.CharField(max_length=10)
    target = models.TextField()
    sha256 = models.CharField(max_length=64, blank=True)
    risk_level = models.CharField(max_length=20)
    score = models.PositiveIntegerField()
    details = models.TextField()
    scanned_at = models.DateTimeField(auto_now_add=True)
