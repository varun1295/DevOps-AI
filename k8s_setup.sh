#!/bin/bash
set -e
nodes=("controlplane" "node01" "node02")
for node in  "${nodes[@]}"; do
  echo "=============================="
  echo "Configuring $node"
  echo "=============================="
  sshpass -e ssh -t -o StrictHostKeyChecking=no vagrant@$node << 'EOF'
    set -e

    sudo apt-get update

    sudo apt-get install -y apt-transport-https ca-certificates curl gpg

    if [ ! -d /etc/apt/keyrings ]; then
    sudo mkdir -p /etc/apt/keyrings
    fi

    curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.35/deb/Release.key | \
      sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg

    echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.35/deb/ /' | \
      sudo tee /etc/apt/sources.list.d/kubernetes.list

    sudo apt-get update

    sudo apt-get install -y kubelet kubeadm kubectl

    sudo apt-mark hold kubelet kubeadm kubectl

    sudo systemctl enable --now kubelet

    echo "Finished on $(hostname)"
EOF


done

echo "All nodes configured."
