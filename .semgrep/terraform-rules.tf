# Test cases for .semgrep/terraform-rules.yml (semgrep --test). Never applied.

# ruleid: tf-sagemaker-notebook-root-access, tf-sagemaker-notebook-direct-internet
resource "aws_sagemaker_notebook_instance" "defaults" {
  name          = "research"
  role_arn      = "arn:aws:iam::123456789012:role/notebook"
  instance_type = "ml.t3.medium"
}

# ok: tf-sagemaker-notebook-root-access, tf-sagemaker-notebook-direct-internet
resource "aws_sagemaker_notebook_instance" "locked" {
  name                   = "research"
  role_arn               = "arn:aws:iam::123456789012:role/notebook"
  instance_type          = "ml.t3.medium"
  root_access            = "Disabled"
  direct_internet_access = "Disabled"
  subnet_id              = "subnet-0123456789abcdef0"
}

# ruleid: tf-bedrock-agent-without-guardrail
resource "aws_bedrockagent_agent" "support" {
  agent_name              = "support"
  agent_resource_role_arn = "arn:aws:iam::123456789012:role/agent"
  foundation_model        = "anthropic.claude-v2"
}

# ok: tf-bedrock-agent-without-guardrail
resource "aws_bedrockagent_agent" "guarded" {
  agent_name              = "guarded"
  agent_resource_role_arn = "arn:aws:iam::123456789012:role/agent"
  foundation_model        = "anthropic.claude-v2"
  guardrail_configuration {
    guardrail_identifier = "gr-123"
    guardrail_version    = "1"
  }
}

# ruleid: tf-azure-openai-public-network, tf-azure-openai-api-keys
resource "azurerm_cognitive_account" "openai" {
  name                = "openai"
  location            = "westeurope"
  resource_group_name = "ai"
  kind                = "OpenAI"
  sku_name            = "S0"
}

# ok: tf-azure-openai-public-network, tf-azure-openai-api-keys
resource "azurerm_cognitive_account" "private" {
  name                          = "openai-private"
  location                      = "westeurope"
  resource_group_name           = "ai"
  kind                          = "OpenAI"
  sku_name                      = "S0"
  public_network_access_enabled = false
  local_auth_enabled            = false
}

# ok: tf-azure-openai-public-network
# ruleid: tf-azure-openai-api-keys
resource "azurerm_cognitive_account" "acl" {
  name                = "openai-acl"
  location            = "westeurope"
  resource_group_name = "ai"
  kind                = "AIServices"
  sku_name            = "S0"
  network_acls {
    default_action = "Deny"
  }
}

# ok: tf-azure-openai-public-network, tf-azure-openai-api-keys
resource "azurerm_cognitive_account" "speech" {
  name                = "speech"
  location            = "westeurope"
  resource_group_name = "ai"
  kind                = "SpeechServices"
  sku_name            = "S0"
}

# ruleid: tf-vertex-workbench-public-ip
resource "google_workbench_instance" "open" {
  name     = "open"
  location = "europe-west1-b"
}

# ok: tf-vertex-workbench-public-ip
resource "google_workbench_instance" "private" {
  name     = "private"
  location = "europe-west1-b"
  gce_setup {
    disable_public_ip = true
  }
}
