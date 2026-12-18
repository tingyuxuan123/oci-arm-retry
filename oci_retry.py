"""Patched OCI Ampere A1 retry script (based on flyfishes/oci-arm-retry audit).

Defaults target the current Always Free allowance: 2 OCPU / 12 GB / 100 GB.
Safety changes vs upstream:
- Stops if an A1 instance already exists (prevents duplicate/paid instances on PAYG).
- Stops if existing boot+block volumes + the new boot volume would exceed 200 GB.
- Only retries "Out of host capacity"; 429 backs off 10 minutes; other API
  errors stop the chain instead of retrying forever.
- Rotates availability domains (Osaka has one, other home regions may have more).
- Reuses an existing internet gateway; merges security-list ingress rules
  instead of replacing them.
- Does not print full OCIDs (public GitHub Actions logs).

Run via GitHub Actions with OCI credentials in Secrets, or locally with
~/.oci/config. Never commit the API private key.
"""

import datetime
import os
import time

import oci

# --- Configuration -----------------------------------------------------------
INSTANCE_NAME = "arm-server"
UBUNTU_VERSION = "24.04"
ARM_OCPUS = 2
ARM_MEMORY_IN_GBS = 12
BOOT_VOLUME_SIZE_IN_GBS = 100
RETRY_INTERVAL = 300  # seconds, capacity errors only (5 min, user set 2026-12-18)
RATE_LIMIT_BACKOFF = 600  # seconds after HTTP 429
MAX_TOTAL_VOLUME_GBS = 200  # Always Free boot + block volume allowance
OPEN_PORTS = [22, 80, 443]
# -----------------------------------------------------------------------------

config = oci.config.from_file()
COMPARTMENT_ID = config["tenancy"]  # root compartment


def load_ssh_public_key():
    path = config.get("ssh_public_key_file")
    if not path:
        raise SystemExit(
            "No SSH public key: add ssh_public_key_file=<path to .pub> to the "
            "OCI config (GitHub Actions: OCI_SSH_PUBLIC_KEY secret)."
        )
    path = os.path.expanduser(path)
    try:
        with open(path, encoding="utf-8-sig") as f:
            key = f.read().strip()
    except OSError as e:
        raise SystemExit(f"Cannot read SSH public key file {path}: {e}")
    if not key:
        raise SystemExit(f"SSH public key file is empty: {path}")
    if "PRIVATE KEY" in key:
        raise SystemExit(f"{path} is a private key; point to the .pub file.")
    return key


SSH_PUBLIC_KEY = load_ssh_public_key()


def existing_a1_instances():
    compute = oci.core.ComputeClient(config)
    instances = compute.list_instances(
        COMPARTMENT_ID, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
    ).data
    return [
        i
        for i in instances
        if i.shape == "VM.Standard.A1.Flex"
        and i.lifecycle_state not in ("TERMINATED", "TERMINATING")
    ]


def check_no_existing_a1():
    found = existing_a1_instances()
    if found:
        states = ", ".join(
            f"{i.display_name}({i.lifecycle_state})" for i in found
        )
        raise SystemExit(
            f"Existing A1 instance(s) found: {states}. Stopping to avoid a "
            "duplicate or paid instance. Delete/rename it first if intended."
        )


def check_volume_budget(ad_names):
    storage = oci.core.BlockstorageClient(config)
    retry = oci.retry.DEFAULT_RETRY_STRATEGY
    used = 0
    for ad in ad_names:
        for vol in storage.list_boot_volumes(
            availability_domain=ad,
            compartment_id=COMPARTMENT_ID,
            retry_strategy=retry,
        ).data:
            if vol.lifecycle_state not in ("TERMINATED", "TERMINATING"):
                used += vol.size_in_gbs or 0
        for vol in storage.list_volumes(
            compartment_id=COMPARTMENT_ID,
            availability_domain=ad,
            retry_strategy=retry,
        ).data:
            if vol.lifecycle_state not in ("TERMINATED", "TERMINATING"):
                used += vol.size_in_gbs or 0
    print(f"Existing boot+block volume usage: {used} GB")
    if used + BOOT_VOLUME_SIZE_IN_GBS > MAX_TOTAL_VOLUME_GBS:
        raise SystemExit(
            f"{used} GB already used; adding {BOOT_VOLUME_SIZE_IN_GBS} GB "
            f"would exceed the {MAX_TOTAL_VOLUME_GBS} GB free allowance. "
            "Lower BOOT_VOLUME_SIZE_IN_GBS or remove old volumes first."
        )


def get_availability_domains():
    identity = oci.identity.IdentityClient(config)
    ads = identity.list_availability_domains(
        COMPARTMENT_ID, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY
    ).data
    if not ads:
        raise SystemExit("No availability domains returned for this tenancy.")
    return [ad.name for ad in ads]


def get_ubuntu_arm_image():
    compute = oci.core.ComputeClient(config)
    images = compute.list_images(
        COMPARTMENT_ID,
        operating_system="Canonical Ubuntu",
        operating_system_version=UBUNTU_VERSION,
        shape="VM.Standard.A1.Flex",
        sort_by="TIMECREATED",
        sort_order="DESC",
        retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY,
    ).data
    if not images:
        raise SystemExit(f"Ubuntu {UBUNTU_VERSION} ARM image not found.")
    return images[0].id


def ensure_network():
    network = oci.core.VirtualNetworkClient(config)
    retry = oci.retry.DEFAULT_RETRY_STRATEGY

    vcns = network.list_vcns(
        COMPARTMENT_ID, display_name="retry-vcn", retry_strategy=retry
    ).data
    if vcns:
        vcn = vcns[0]
        print("Using existing VCN (retry-vcn)")
    else:
        vcn = network.create_vcn(
            oci.core.models.CreateVcnDetails(
                compartment_id=COMPARTMENT_ID,
                display_name="retry-vcn",
                cidr_block="10.0.0.0/16",
            )
        ).data
        print("Created VCN (retry-vcn)")

    gateways = network.list_internet_gateways(
        COMPARTMENT_ID, vcn_id=vcn.id, retry_strategy=retry
    ).data
    enabled = [g for g in gateways if g.is_enabled]
    if enabled:
        ig = enabled[0]
        print("Using existing internet gateway")
    else:
        ig = network.create_internet_gateway(
            oci.core.models.CreateInternetGatewayDetails(
                compartment_id=COMPARTMENT_ID,
                vcn_id=vcn.id,
                display_name="retry-ig",
                is_enabled=True,
            )
        ).data
        print("Created internet gateway")

    route_table = network.get_route_table(
        vcn.default_route_table_id, retry_strategy=retry
    ).data
    rules = list(route_table.route_rules or [])
    if not any(r.destination == "0.0.0.0/0" for r in rules):
        rules.append(
            oci.core.models.RouteRule(
                destination="0.0.0.0/0", network_entity_id=ig.id
            )
        )
        network.update_route_table(
            vcn.default_route_table_id,
            oci.core.models.UpdateRouteTableDetails(route_rules=rules),
        )
        print("Added default route via internet gateway")

    security_lists = network.list_security_lists(
        COMPARTMENT_ID, vcn_id=vcn.id, retry_strategy=retry
    ).data
    if security_lists:
        sl = security_lists[0]
        ingress = list(sl.ingress_security_rules or [])
        open_already = set()
        for rule in ingress:
            if rule.protocol == "6" and rule.source == "0.0.0.0/0":
                tcp = rule.tcp_options
                if tcp and tcp.destination_port_range:
                    open_already.update(
                        range(
                            tcp.destination_port_range.min,
                            tcp.destination_port_range.max + 1,
                        )
                    )
        missing = [p for p in OPEN_PORTS if p not in open_already]
        if missing:
            for port in missing:
                ingress.append(
                    oci.core.models.IngressSecurityRule(
                        protocol="6",
                        source="0.0.0.0/0",
                        tcp_options=oci.core.models.TcpOptions(
                            destination_port_range=oci.core.models.PortRange(
                                min=port, max=port
                            )
                        ),
                    )
                )
            network.update_security_list(
                sl.id,
                oci.core.models.UpdateSecurityListDetails(
                    ingress_security_rules=ingress,
                    egress_security_rules=sl.egress_security_rules,
                ),
            )
            print(f"Opened missing ports: {missing}")

    subnets = network.list_subnets(
        COMPARTMENT_ID, vcn_id=vcn.id, display_name="retry-subnet",
        retry_strategy=retry,
    ).data
    if subnets:
        print("Using existing subnet (retry-subnet)")
        return subnets[0].id
    subnet = network.create_subnet(
        oci.core.models.CreateSubnetDetails(
            compartment_id=COMPARTMENT_ID,
            vcn_id=vcn.id,
            display_name="retry-subnet",
            cidr_block="10.0.0.0/24",
            prohibit_public_ip_on_vnic=False,
        )
    ).data
    print("Created subnet (retry-subnet)")
    return subnet.id


def try_create_instance(subnet_id, ad_name, image_id):
    compute = oci.core.ComputeClient(config)
    return compute.launch_instance(
        oci.core.models.LaunchInstanceDetails(
            compartment_id=COMPARTMENT_ID,
            display_name=INSTANCE_NAME,
            availability_domain=ad_name,
            shape="VM.Standard.A1.Flex",
            shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                ocpus=ARM_OCPUS, memory_in_gbs=ARM_MEMORY_IN_GBS
            ),
            source_details=oci.core.models.InstanceSourceViaImageDetails(
                image_id=image_id,
                boot_volume_size_in_gbs=BOOT_VOLUME_SIZE_IN_GBS,
                boot_volume_vpus_per_gb=120,
            ),
            create_vnic_details=oci.core.models.CreateVnicDetails(
                subnet_id=subnet_id, assign_public_ip=True
            ),
            metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
        )
    ).data


def main():
    print("Checking for existing A1 instances...")
    check_no_existing_a1()

    ad_names = get_availability_domains()
    print(f"Availability domains: {ad_names}")
    check_volume_budget(ad_names)

    subnet_id = ensure_network()
    image_id = get_ubuntu_arm_image()
    print(f"Ubuntu {UBUNTU_VERSION} ARM image ready")

    attempt = 0
    while True:
        attempt += 1
        ad_name = ad_names[(attempt - 1) % len(ad_names)]
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"\n[{now}] Attempt #{attempt} in {ad_name}...")
        try:
            instance = try_create_instance(subnet_id, ad_name, image_id)
            print("\nSuccess! Instance created.")
            print(f"Name: {instance.display_name}")
            print(f"State: {instance.lifecycle_state}")
            print("Check the OCI Console for the public IP.")
            return
        except oci.exceptions.ServiceError as e:
            message = e.message or str(e)
            if "Out of host capacity" in message:
                print("Out of capacity, retrying...")
                time.sleep(RETRY_INTERVAL)
            elif e.status == 429 or e.code == "TooManyRequests":
                print(f"Rate limited (429), backing off {RATE_LIMIT_BACKOFF}s...")
                time.sleep(RATE_LIMIT_BACKOFF)
            else:
                raise SystemExit(
                    f"Stopping on non-capacity API error "
                    f"[{e.status} {e.code}]: {message}"
                )
        except Exception as e:  # network timeout etc.
            print(f"Network/other error ({type(e).__name__}); "
                  "checking whether an instance was created...")
            if existing_a1_instances():
                print("An A1 instance now exists; treating as success.")
                return
            time.sleep(RETRY_INTERVAL)


if __name__ == "__main__":
    main()
