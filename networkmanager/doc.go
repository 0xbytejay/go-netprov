// Package networkmanager provisions a Linux Wi-Fi interface over the
// NetworkManager D-Bus API. It requires permission to scan, manage system
// connection profiles, and activate the selected device.
//
// The backend saves GoNetProv profiles to disk and enables their autoconnect.
// Reset only removes profiles marked as owned by the backend on its interface.
// A context cancellation stops the caller's wait, while NetworkManager keeps
// any profile already saved by the request.
//
// Connect supports open, enhanced-open, personal WPA, and static WEP networks.
// Enterprise credentials are outside the passphrase-only Wi-Fi interface. For
// networks absent from the scan cache, Connect can try open or WPA-Personal
// activation when the caller did not specify a channel. A channel, when given,
// constrains the access point selected for activation.
package networkmanager
