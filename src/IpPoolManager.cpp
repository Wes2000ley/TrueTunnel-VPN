// IpPoolManager.cpp
#include "IpPoolManager.h"

IpPoolManager::IpPoolManager() {
	for (int i = 10; i < 220; ++i)
		ip_pool_["10.10.100." + std::to_string(i)] = IpStatus::Available;
}

std::optional<std::string> IpPoolManager::assignTentative(const std::string& client_id) {
	std::lock_guard lock(mutex_);
	auto existing = assigned_ips_.find(client_id);
	if (existing != assigned_ips_.end()) {
		auto pool_it = ip_pool_.find(existing->second);
		if (pool_it != ip_pool_.end()) {
			pool_it->second = IpStatus::Available;
		}
		assigned_ips_.erase(existing);
	}
	for (auto& [ip, status] : ip_pool_) {
		if (status == IpStatus::Available) {
			status = IpStatus::Tentative;
			assigned_ips_.emplace(client_id, ip);
			return ip;
		}
	}
	return std::nullopt;
}

bool IpPoolManager::confirm(const std::string& client_id) {
	std::lock_guard lock(mutex_);
	auto it = assigned_ips_.find(client_id);
	if (it == assigned_ips_.end()) {
		return false;
	}
	auto pool_it = ip_pool_.find(it->second);
	if (pool_it == ip_pool_.end() || pool_it->second != IpStatus::Tentative) {
		return false;
	}
	pool_it->second = IpStatus::Confirmed;
	return true;
}

void IpPoolManager::release(const std::string& client_id) {
	std::lock_guard lock(mutex_);
	auto it = assigned_ips_.find(client_id);
	if (it != assigned_ips_.end()) {
		auto pool_it = ip_pool_.find(it->second);
		if (pool_it != ip_pool_.end()) {
			pool_it->second = IpStatus::Available;
		}
		assigned_ips_.erase(it);
	}
}
