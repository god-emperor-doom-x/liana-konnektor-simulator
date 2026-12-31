resource "oci_waas_waas_policy" "shop" {
  compartment_id = var.compartment_id
  domain         = "shop.example.com"

  policy_config {
    is_https_enabled = true
    certificate_id   = var.certificate_id
    tls_protocols    = ["TLS_V1_2", "TLS_V1_3"]
  }
}

variable "compartment_id" { type = string }
variable "certificate_id" { type = string }
