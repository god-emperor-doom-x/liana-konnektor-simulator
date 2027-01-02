resource "azurerm_logic_app_standard" "billing" {
  name                       = "billing-logic-app"
  location                   = "West Europe"
  resource_group_name        = "billing"
  app_service_plan_id        = var.plan_id
  storage_account_name       = var.storage_name
  storage_account_access_key = var.storage_key

  site_config {
    min_tls_version = "1.3"
  }
}

variable "plan_id" { type = string }
variable "storage_name" { type = string }
variable "storage_key" {
  type      = string
  sensitive = true
}
