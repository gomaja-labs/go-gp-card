// Package gpcard groups host-side GlobalPlatform card management codecs.
// Use cmd to construct APDUs, registry and keyset to decode responses,
// uicccfg for UICC installation, and cap for Java Card load files.
// scp03 and the explicitly enabled legacy scp02 provide secure messaging.
// The caller owns transport, card selection, and key provisioning.
package gpcard
