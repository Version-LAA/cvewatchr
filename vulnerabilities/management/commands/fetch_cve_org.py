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
        print(normalized_cves[:3])
        # cve_data = cve_service.obtain_updates()

        # if not cve_data[0]:
        #     self.stdout.write(self.style.ERROR("Failed to fetch cve.org data"))
        #     return

        # enahnced_epss = normalize_cve.enhance_with_epss(cve_data[0])

        # cve_service.save_cve_org_data(enahnced_epss)

        # save_to_affected_products_db(cve_data[1])
        # # self.stdout.write(self.style.SUCCESS(
        # #     f"Successfully saved {len(cve_data)} vulnerabilities"))
