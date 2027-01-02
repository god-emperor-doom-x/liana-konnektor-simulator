resource "aws_iot_domain_configuration" "pike" {
  tls_config {
    security_policy = "IoTSecurityPolicy_TLS13_1_3_2022_10"
  }
  name = "pike"
}
