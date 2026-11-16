terraform {
    required_providers {
        local = {
            source = "hashicorp/local"
        }
    }
}
resource "local_file" "hello" {
    filename = "${path.module}/hello.txt"
    content = "Hello from Bianca's first Terraform run!"
}