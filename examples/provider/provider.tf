# The router's API: see "On the router" in the provider's documentation.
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
}
