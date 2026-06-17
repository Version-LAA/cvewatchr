import requests

from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import logging
from vulnerabilities.models import Vulnerability, AffectedProduct
from datetime import datetime


logger = logging.getLogger(__name__)

# updated function to fetch cve org data


def fetch_cve_org_details():
    url = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/refs/heads/main/cves/delta.json'
    retry = Retry(
        total=10,
        connect=5,
        read=5,
        allowed_methods=['GET'],
        backoff_factor=10,
        status_forcelist=[500, 502, 503, 504]
    )
    session = requests.Session()
    session.mount("http://", HTTPAdapter(max_retries=retry))
    try:
        response = session.get(url, timeout=30)
        response.raise_for_status()
        response_json = response.json()
        all_results = []
        new_findings = response_json.get('new') or []
        updated_findings = response_json.get('updated') or []
        all_results.extend(new_findings)
        all_results.extend(updated_findings)
        return all_results
        logger.info(
            f"Successfully fetched {len(all_results)} records from cve.org")
    except requests.exceptions.HTTPError as errh:
        logger.error("HTTPError obtaining cve.org details: {errh}")
    except requests.exceptions.ConnectionError as errc:
        logger.error("Connection error obtaining cve.org details: {errc}")
    except requests.exceptions.Timeout as errt:
        logger.error("Timout error obtaining cve.org details: {errt}")
    except requests.exceptions.RequestException as err:
        logger.error("Error obtaining cve.org details: {err}")

# updated function to normalize cve org data


def fetch_cve_org_data(details):
    if not details:
        logger.warning("No cve records to fetch for cve.org")
        return []

    retry = Retry(
        total=2,
        backoff_factor=1,
        status_forcelist=[408, 429, 500, 502, 503, 504],
        allowed_methods=['GET'],
        respect_retry_after_header=True
    )

    adapter = HTTPAdapter(max_retries=retry)
    session = requests.Session()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    all_results = []
    for detail in details:
        url = detail.get('githubLink', None)
        cve = detail.get('cveID', 'Unknown')
        if not url:
            logger.warning(f"Unable to obtain the data for {cve}")
            continue
        try:
            response = session.get(url, timeout=20)
            response.raise_for_status()
            response_json = response.json()
            all_results.append(response_json)
        except requests.exceptions.HTTPError as errh:
            logger.error("HTTPError obtaining cve.org data: {errh}")
        except requests.exceptions.ConnectionError as errc:
            logger.error("Connection error obtaining cve.org data: {errc}")
        except requests.exceptions.Timeout as errt:
            logger.error("Timout error obtaining cve.org data: {errt}")
        except requests.exceptions.RequestException as err:
            logger.error("Error obtaining cve.org data: {err}")
    print(
        f'Successfully fetched {len(all_results)} / {len(details)} CVE.org records')
    if not all_results:
        logger.warning(
            f'No results fetched CVE.org ')
    else:
        logger.info(
            f'Successfully fetched {len(all_results)} / {len(details)} CVE.org records')
    return all_results


def normalize_cve_org_data(cve_findings):
    final_cve_results = []
    final_product_results = []

    for cve in cve_findings:

        cve_id = (cve.get('cveMetadata') or {}).get('cveId', 'unknown')

        cve_data = (cve.get('containers') or {}).get('cna')
        if cve_id == 'unknown':
            continue
        elif not cve_data:
            continue

        available_metrics = cve_data.get('metrics') or []
        for metric in available_metrics:
            if 'cvssV3_1' in metric:
                cvss_score = (metric.get('cvssV3_1') or {}
                              ).get('baseScore', None)
            else:
                cvss_score = None
        if not cvss_score:
            continue
        current_date = datetime.now().strftime("%Y-%m-%d")
        references = cve_data.get('references') or []
        published_date = (cve.get('cveMetadata') or {}).get('datePublished')
        if not published_date:
            continue
        last_modification_date = (
            cve.get('cveMetadata') or {}).get('dateUpdated')
        descriptions = cve_data.get('descriptions') or []
        description = descriptions[0].get(
            'value', None) if descriptions else None
        current_cve = {
            'cve_id': cve_id,
            'cvss_score': cvss_score,
            'description': description,
            'published_date': published_date.split('T')[0],
            'last_modification_date': last_modification_date.split('T')[0],
            'references': [ref.get('url') for ref in references],
            'title': cve_data.get('title', 'Unknown'),
            'application_name': None,
            'version': None,
            'epss_score': None,
            'source': 'cveorg.com',
            'is_kev': False,
            'date_added': current_date
        }
        final_cve_results.append(current_cve)

        affected_products = cve_data.get('affected') or []
        if not affected_products:
            continue
        for prod in affected_products:

            current_affected_products = {
                'vendor': prod.get('vendor', 'unkown'),
                'name': prod.get('product', 'unkown'),
                'version': prod.get('versions') or [],
                'vulnerability': cve_id
            }
            final_product_results.append(current_affected_products)

    logger.info(
        f'Normalized {len(final_cve_results)} / {len(cve_findings)} vulnerability records')
    logger.info(
        f'Extracted and normalized {len(final_product_results)} product records')
    return (final_cve_results, final_product_results)


def parse_version(affected_list):
    # affected is a list of dictionaries
    # all seem to include vendor, product (another list of dictionsaries with version)
    # parse version list within cve.org dataset

    parsed_version = []
    # affected_products = affected_list.get('versions', None)
    if affected_list == None:
        return parse_version

    # for i in affected_list:
    #     print(i)
    #     print("")

    return parsed_version


def fetch_cve_data(url):

    try:
        response = requests.get(url)
        response.raise_for_status()
        response_json = response.json()
        published_date = response_json['cveMetadata']['datePublished'].split('T')[
            0]
        valid_cve_data = response_json.get('containers', False)
        if valid_cve_data:
            valid_cve_data = valid_cve_data.get('cna', False)

        cvss_score = None
        if valid_cve_data != False:
            available_metrics = valid_cve_data.get('metrics', [])
            for metric in available_metrics:
                if 'cvssV3_1' in metric:
                    cvss_score = metric['cvssV3_1'].get('baseScore', None)
                    break
                else:
                    cvss_score = None

            affected_version = valid_cve_data.get('affected', None)
            if affected_version:
                version_results = []
                for version in affected_version:
                    version_output = {
                        'vulnerability': response_json['cveMetadata']['cveId'],
                        'name': version.get('product', None),
                        'vendor': version.get('vendor', None),
                        'version': version.get('versions', [])
                    }
                    version_results.append(version_output)

            output = {
                'published_date': published_date,
                'title': valid_cve_data.get('title', None),
                'description': valid_cve_data.get('descriptions')[0].get('value', None),
                'cvss_score': cvss_score,
                'version': None,
                'application_name': valid_cve_data.get('affected')[0].get('product', None),
                'cve_id': response_json['cveMetadata']['cveId'],
                'raw_affected': version_results,
            }
            return output
        else:
            logger.debug(
                f'error parsing {response_json['cveMetadata']['cveId']}')
            return False
    except requests.exceptions.HTTPError as errh:
        logger.error(f"HTTP Error: {errh}")
    except requests.exceptions.ConnectionError as errc:
        logger.error(f"Connection error occured: {errc}")
    except requests.exceptions.Timeout as errt:
        logger.error(f"Timeout error occured: {errt}")
    except requests.exceptions.RequestException as err:
        logger.error(f"Something else: {err}")
        return None


def obtain_updates():
    delta_file_url = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/refs/heads/main/cves/delta.json'
    try:
        all_vulns = []
        all_products = []
        response = requests.get(delta_file_url)
        response.raise_for_status()
        logger.info("CVE Org Data pulled successfully")
        response_json = response.json()
        new_vulns = response_json.get('new', False)

        if new_vulns != False:
            for vuln in new_vulns:
                cveid = vuln.get('cveId', None)
                github_url = vuln.get('githubLink', None)
                vuln_long_data = fetch_cve_data(github_url) or {}
                title = vuln_long_data.get('title', None)
                cvss_score = vuln_long_data.get('cvss_score', None)
                version = vuln_long_data.get('version', None)
                description = vuln_long_data.get('description', None)
                published_date = vuln_long_data.get('published_date', None)
                application_name = vuln_long_data.get(
                    'application_name', None),
                raw_affected = vuln_long_data.get('raw_affected', None)
                vuln_data = {
                    'cve_id': cveid,
                    'source': 'cve.org',
                    'title': title,
                    'cvss_score': cvss_score,
                    'description': description,
                    'application_name': application_name,
                    'version': version,
                    'published_date': published_date,
                    'last_modification_date': published_date,
                    'references': [vuln.get('cveOrgLink', None)],
                    'epss_score': None,

                }
                all_products.extend(raw_affected)
                all_vulns.append(vuln_data)

        return (all_vulns, all_products)
    except requests.exceptions.HTTPError as errh:
        logger.error(f"Http ERROR of CVE ORG: {errh}")
    except requests.exceptions.ConnectionError as errc:
        logger.error(f"Connection error obtaintin CVEORG: {errc}")
    except requests.exceptions.Timeout as errt:
        logger.error(f"Timeout error obtaintin cveorg data: {errt}")
    except requests.exceptions.RequestException as erro:
        logger.error(f"Other error: {erro}")


def save_cve_org_data(parsed_data):
    # convert the list of dicts into an iterable of model instances

    instances = [Vulnerability(**data) for data in parsed_data]

    # single batch db insert
    try:

        Vulnerability.objects.bulk_create(
            instances,
            update_conflicts=True,
            unique_fields=['cve_id'],
            update_fields=[
                'cvss_score',
                'description',
                'published_date',
                'references',
                'title',
                'application_name',
                'version'
            ]
        )
        logger.info(
            f"updated data {len(instances)} vulnerability records to db")

    except Exception as e:
        logger.error(f"Failed to save vulnerabilities:{e}")
        raise
