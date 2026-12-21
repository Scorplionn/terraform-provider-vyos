terraform {
  required_providers {
    vyos = {
      source = "Scorplionn/vyos"
    }
  }
}

provider "vyos" {
  url = "https://192.0.2.10"

  # VYOS_KEY is read from the environment, and so in no file.
  ca_cert_file = "router-192.0.2.10.pem"

  # The built-in certificate is made out to the router's host name, and
  # url carries its address.
  tls_server_name = "edge-01"
}

# The system settings, owned in full: any other name server on the router
# goes at the next apply.
resource "vyos_config_tree" "system" {
  path = "system"

  values = {
    "host-name"   = "edge-01"
    "domain-name" = "example.net"
    "time-zone"   = "Europe/Berlin"
  }

  lists = {
    "name-server" = ["192.0.2.53", "2001:db8::53"]
  }
}

# Tag nodes: one named node per value, with what is under each declared by
# a path through it.
resource "vyos_config_tree" "static_routes" {
  path = "protocols static"

  lists = {
    "route" = ["10.0.0.0/8", "172.16.0.0/12"]
  }

  flags = [
    "route 10.0.0.0/8 next-hop 192.0.2.1",
    "route 172.16.0.0/12 next-hop 192.0.2.2",
  ]

  values = {
    "route 10.0.0.0/8 description" = "to the lab"
  }
}

# One path, two resources: each owns the nodes it declares, and says what
# it leaves alone.
resource "vyos_config_tree" "wan" {
  path = "interfaces ethernet eth0"

  values = {
    "description" = "uplink"
    "mtu"         = "9000"
  }

  ignore_keys = [
    "address", # vyos_config_tree.wan_addresses
    "hw-id",   # the router's own
  ]
}

resource "vyos_config_tree" "wan_addresses" {
  path = "interfaces ethernet eth0"

  lists = {
    "address" = ["192.0.2.10/24", "2001:db8::10/64"]
  }
}

# A secret that is written nowhere: not to the plan, not to the state. The
# router keeps this one as it is, and the provider checks that it holds it.
resource "vyos_config_tree" "api" {
  path = "service https"

  lists = {
    "api keys id" = ["terraform"]
  }

  secrets_wo = {
    "api keys id terraform key" = "A_LONG_RANDOM_SECRET"
  }

  # Change this to send the key again.
  secrets_wo_version = "1"
}

# A password the router replaces with a hash when it commits. It is declared
# write-only, and what the router made of it goes with the resource when it
# is destroyed. The provider checks that the hash is this password's, and
# keeps a digest of it: a plan fails if the password is changed on the
# router, and changing secrets_wo_version sends it again.
resource "vyos_config_tree" "login" {
  path = "system login"

  values = {
    "user admin full-name" = "Administrator"
  }

  secrets_wo = {
    "user admin authentication plaintext-password" = var.admin_password
  }

  # Change this to send the password again.
  secrets_wo_version = "1"
}

variable "admin_password" {
  type      = string
  sensitive = true
}
