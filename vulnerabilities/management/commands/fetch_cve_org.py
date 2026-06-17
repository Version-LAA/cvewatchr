from django.core.management.base import BaseCommand
import vulnerabilities.services.cve_org_service as cve_service
import vulnerabilities.services.normalize_cve_data_service as normalize_cve
from vulnerabilities.services.update_affected_product import save_to_affected_products_db


class Command(BaseCommand):
    help = "CVE Org Parser"

    def handle(self, *args, **options):
        self.stdout.write("Fetching CVE.org data...")
        cve_org_details = cve_service.fetch_cve_org_details()
        fetched_cve_org_data = cve_service.fetch_cve_org_data(cve_org_details)
        normalized_cves = cve_service.normalize_cve_org_data(
            fetched_cve_org_data)

        if not normalized_cves[0]:
            self.stdout.write(self.style.ERROR("No cve.org data returned"))
        else:
            enhanced_epss = normalize_cve.enhance_with_epss(normalized_cves[0])

        cve_service.save_cve_org_data(enhanced_epss)

        if not normalized_cves[1]:
            self.stdout.write(self.style.WARNING(
                "No cve.org related product data returned"))
        else:
            save_to_affected_products_db(normalized_cves[1])
            self.stdout.write(self.style.SUCCESS(
                f"Successfully saved {len(normalized_cves[1])} vulnerability products to db"))
