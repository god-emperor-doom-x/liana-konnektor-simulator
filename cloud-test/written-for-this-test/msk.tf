resource "aws_msk_configuration" "orders" {
  name              = "orders"
  kafka_versions    = ["3.8.x"]
  server_properties = <<-EOT
    auto.create.topics.enable = false
    tls.security.policy = MSK-TLSv1.3-Only-2026
  EOT
}
