terraform {
  required_version = ">= 1.6.0"
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0"
    }
  }
}
provider "docker" {}

resource "docker_network" "security_platform" {
  name = "cns-registry-network"
}

resource "docker_image" "registry" {
  name         = "registry:2"
  keep_locally = true
}

resource "docker_container" "local_registry" {
  name  = "cns-local-registry"
  image = docker_image.registry.image_id
  ports {
    internal = 5000
    external = 5050
    ip       = "127.0.0.1"
  }
  networks_advanced {
    name = docker_network.security_platform.name
  }
  restart = "unless-stopped"
}
output "registry_endpoint" {
  description = "Host-local endpoint for optional registry practice"
  value       = "localhost:5050"
}
