resource "aws_kms_key" "invoices" {
  description              = "Signs invoices"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_2048"
}
