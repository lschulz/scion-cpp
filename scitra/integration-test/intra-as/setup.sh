#!/bin/sh

set -e

ip netns add host0
ip netns add host1

ip link add veth0 type veth peer name veth1
ip link add veth2 type veth peer name veth3

# AS 1-64512 Bridge
ip link add name as64512 type bridge
ip link set veth1 master as64512
ip link set veth3 master as64512
ip link set dev veth1 up
ip link set dev veth3 up
ip addr add dev as64512 fd00:10fc::1/64
ip link set dev as64512 up

# Host 0
ip link set veth0 netns host0
ip netns exec host0 ip addr add dev lo ::1/128
ip netns exec host0 ip link set dev lo up
ip netns exec host0 ip addr add dev veth0 fd00:10fc::2/64
ip netns exec host0 ip link set dev veth0 up

# Host 1
ip link set veth2 netns host1
ip netns exec host1 ip addr add dev lo ::1/128
ip netns exec host1 ip link set dev lo up
ip netns exec host1 ip addr add dev veth2 fd00:10fc::3/64
ip netns exec host1 ip link set dev veth2 up
