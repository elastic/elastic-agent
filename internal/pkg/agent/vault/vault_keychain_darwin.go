// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build darwin

package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// The macOS Keychain is accessed through the (deprecated, but still the only
// API that supports the System keychain with a custom ACL) SecKeychain* C API
// of Security.framework. It is called using purego so that the binary does not
// require cgo.

// Variables, not constants, so that tests can exercise the library loading failures.
var (
	securityFrameworkPath       = "/System/Library/Frameworks/Security.framework/Security"
	coreFoundationFrameworkPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

	// loadAPI loads the keychain API. It is replaced by tests with a fake.
	loadAPI = loadKeychainAPI

	// maxValueLen is the largest name, key or value the Security API can take, as it uses uint32
	// lengths. It is lowered by tests, which cannot allocate values this large.
	maxValueLen uint64 = math.MaxUint32
)

const (
	errSecSuccess      int32 = 0
	errSecItemNotFound int32 = -25300
	errSecDuplicateItm int32 = -25299

	kSecPreferencesDomainSystem int32 = 1

	kSecGenericPasswordItemClass uint32 = 0x67656e70 // 'genp'
	kSecLabelItemAttr            uint32 = 0x6c61626c // 'labl'
	kSecAccountItemAttr          uint32 = 0x61636374 // 'acct'
	kSecServiceItemAttr          uint32 = 0x73766365 // 'svce'

	kCFStringEncodingUTF8 uint32 = 0x08000100

	cssmACLProcessSelectorCurrentVersion uint16 = 0x0101
	cssmACLMatchUID                      uint16 = 0x0001
	cssmACLSubjectTypeProcess            uint32 = 0x00010003
	cssmListElementWordID                uint32 = 2
	cssmACLAuthorizationAny              uint32 = 1
)

// Mirrors of the CSSM structures needed to build an access object. Layouts are
// the natural 64-bit layouts of the Security framework headers and are checked
// in vault_keychain_darwin_test.go.

type cssmData struct {
	Length uintptr
	Data   *byte
}

type cssmList struct {
	ListType uint32
	_        uint32
	Head     *cssmListElement
	Tail     *cssmListElement
}

// cssmListElement is CSSM_LIST_ELEMENT; the trailing union is only ever used as
// a CSSM_DATA ("Word") here and is sized as the larger CSSM_LIST member.
type cssmListElement struct {
	Next        *cssmListElement
	WordID      uint32
	ElementType uint32
	Word        cssmData
	_           uintptr
}

type cssmACLProcessSubjectSelector struct {
	Version uint16
	Mask    uint16
	UID     uint32
	GID     uint32
}

type cssmACLOwnerPrototype struct {
	TypedSubject cssmList
	Delegate     int32
	_            int32
}

type cssmAuthorizationGroup struct {
	NumberOfAuthTags uint32
	_                uint32
	AuthTags         *uint32
}

type cssmACLEntryPrototype struct {
	TypedSubject  cssmList
	Delegate      int32
	_             int32
	Authorization cssmAuthorizationGroup
	TimeRange     [32]byte // CSSM_ACL_VALIDITY_PERIOD
	EntryTag      [68]byte // CSSM_STRING
	_             [4]byte
}

type cssmACLEntryInfo struct {
	EntryPublicInfo cssmACLEntryPrototype
	EntryHandle     uintptr
}

type secKeychainAttribute struct {
	Tag    uint32
	Length uint32
	Data   *byte
}

type secKeychainAttributeList struct {
	Count uint32
	_     uint32
	Attr  *secKeychainAttribute
}

type keychainAPI struct {
	setPreferenceDomain   func(domain int32) int32
	findGenericPassword   func(keychain uintptr, serviceLen uint32, service *byte, accountLen uint32, account *byte, pwdLen *uint32, pwd *unsafe.Pointer, item *uintptr) int32
	itemFreeContent       func(attrList unsafe.Pointer, data unsafe.Pointer) int32
	itemModify            func(item uintptr, attrList unsafe.Pointer, length uint32, data *byte) int32
	itemCreateFromContent func(class uint32, attrList *secKeychainAttributeList, length uint32, data *byte, keychain uintptr, access uintptr, item *uintptr) int32
	itemDelete            func(item uintptr) int32
	accessCreate          func(owner *cssmACLOwnerPrototype, aclCount uint32, acls *cssmACLEntryInfo, access *uintptr) int32
	copyErrorMessage      func(status int32, reserved uintptr) uintptr
	cfRelease             func(ref uintptr)
	cfStringGetLength     func(s uintptr) int
	cfStringGetCString    func(s uintptr, buf *byte, size int, encoding uint32) bool
}

var (
	keychainAPIOnce sync.Once
	keychainAPIVal  *keychainAPI
	keychainAPIErr  error
)

func loadKeychainAPI() (*keychainAPI, error) {
	keychainAPIOnce.Do(func() {
		keychainAPIVal, keychainAPIErr = openKeychainAPI()
	})
	return keychainAPIVal, keychainAPIErr
}

func openKeychainAPI() (api *keychainAPI, err error) {
	// RegisterLibFunc panics when a symbol cannot be found.
	defer func() {
		if r := recover(); r != nil {
			api = nil
			err = fmt.Errorf("could not load keychain functions: %v", r)
		}
	}()

	sec, err := purego.Dlopen(securityFrameworkPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("could not load Security.framework: %w", err)
	}
	cf, err := purego.Dlopen(coreFoundationFrameworkPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("could not load CoreFoundation.framework: %w", err)
	}

	api = &keychainAPI{}
	purego.RegisterLibFunc(&api.setPreferenceDomain, sec, "SecKeychainSetPreferenceDomain")
	purego.RegisterLibFunc(&api.findGenericPassword, sec, "SecKeychainFindGenericPassword")
	purego.RegisterLibFunc(&api.itemFreeContent, sec, "SecKeychainItemFreeContent")
	purego.RegisterLibFunc(&api.itemModify, sec, "SecKeychainItemModifyAttributesAndData")
	purego.RegisterLibFunc(&api.itemCreateFromContent, sec, "SecKeychainItemCreateFromContent")
	purego.RegisterLibFunc(&api.itemDelete, sec, "SecKeychainItemDelete")
	purego.RegisterLibFunc(&api.accessCreate, sec, "SecAccessCreateFromOwnerAndACL")
	purego.RegisterLibFunc(&api.copyErrorMessage, sec, "SecCopyErrorMessageString")
	purego.RegisterLibFunc(&api.cfRelease, cf, "CFRelease")
	purego.RegisterLibFunc(&api.cfStringGetLength, cf, "CFStringGetLength")
	purego.RegisterLibFunc(&api.cfStringGetCString, cf, "CFStringGetCString")
	return api, nil
}

// lenU32 returns the length as the uint32 the Security API takes. Lengths above
// math.MaxUint32 are rejected by the guard in checkLengths before any call.
func lenU32[T ~string | ~[]byte](v T) uint32 {
	return uint32(len(v)) //nolint:gosec // lengths are validated by checkLengths
}

// checkLengths ensures the values fit the uint32 lengths of the Security API.
func checkLengths(name, key string, data []byte) error {
	if uint64(len(name)) > maxValueLen || uint64(len(key)) > maxValueLen || uint64(len(data)) > maxValueLen {
		return errors.New("keychain value too large")
	}
	return nil
}

// DarwinKeychainVault represents encrypted storage using the Darwin keychain.
type DarwinKeychainVault struct {
	name string
	api  *keychainAPI
	mx   sync.Mutex
}

// NewDarwinKeyChainVault initializes the keychain vault store
// Call Close when done to release the resources
func NewDarwinKeyChainVault(ctx context.Context, opts Options) (*DarwinKeychainVault, error) {
	api, err := loadAPI()
	if err != nil {
		return nil, fmt.Errorf("could not open keychain: %w", err)
	}

	// Select the System keychain as the default for the process. A nil
	// keychain reference passed to the item functions below then refers to it.
	if err := api.statusToError(api.setPreferenceDomain(kSecPreferencesDomainSystem)); err != nil {
		return nil, fmt.Errorf("could not open keychain: %w", err)
	}

	return &DarwinKeychainVault{
		name: opts.entryName,
		api:  api,
	}, nil
}

// Close closes the vault store
func (v *DarwinKeychainVault) Close() error {
	return nil
}

// Set sets the key in the vault store
func (v *DarwinKeychainVault) Set(ctx context.Context, key string, data []byte) error {
	if err := checkLengths(v.name, key, data); err != nil {
		return err
	}

	v.mx.Lock()
	defer v.mx.Unlock()

	status := v.updateItem(key, data)
	if status != errSecItemNotFound {
		return v.api.statusToError(status)
	}

	var access uintptr
	status = v.api.createAccessWithUID(0, &access) // 0 for root uid
	if status == errSecSuccess {
		var item uintptr
		status = v.createItem(key, data, access, &item)
		if status == errSecDuplicateItm {
			status = v.updateItem(key, data)
		}
		if item != 0 {
			v.api.cfRelease(item)
		}
	}
	if access != 0 {
		v.api.cfRelease(access)
	}
	return v.api.statusToError(status)
}

// Get retrieves the key from the vault store
func (v *DarwinKeychainVault) Get(ctx context.Context, key string) ([]byte, error) {
	if err := checkLengths(v.name, key, nil); err != nil {
		return nil, err
	}

	v.mx.Lock()
	defer v.mx.Unlock()

	pwd, item, status := v.find(key, true)
	if status != errSecSuccess {
		return nil, v.api.statusToError(status)
	}
	defer v.release(pwd, item)

	if pwd.ptr == nil {
		return []byte{}, nil
	}
	return bytes.Clone(unsafe.Slice((*byte)(pwd.ptr), pwd.length)), nil
}

// Exists checks if the key exists
func (v *DarwinKeychainVault) Exists(ctx context.Context, key string) (bool, error) {
	if err := checkLengths(v.name, key, nil); err != nil {
		return false, err
	}

	v.mx.Lock()
	defer v.mx.Unlock()

	_, item, status := v.find(key, false)
	if item != 0 {
		v.api.cfRelease(item)
	}
	switch status {
	case errSecSuccess:
		return true, nil
	case errSecItemNotFound:
		return false, nil
	}
	return false, v.api.statusToError(status)
}

// Remove will remove a key from the keychain.
func (v *DarwinKeychainVault) Remove(ctx context.Context, key string) error {
	if err := checkLengths(v.name, key, nil); err != nil {
		return err
	}

	v.mx.Lock()
	defer v.mx.Unlock()

	_, item, status := v.find(key, false)
	if status == errSecSuccess {
		status = v.api.itemDelete(item)
	}
	if item != 0 {
		v.api.cfRelease(item)
	}
	return v.api.statusToError(status)
}

type keychainPassword struct {
	ptr    unsafe.Pointer
	length int
}

// find looks up the generic password item. The key is used as the service and
// the vault entry name as the account. A returned item must be released with
// CFRelease, and the returned password (only requested with withData) with
// release.
func (v *DarwinKeychainVault) find(key string, withData bool) (keychainPassword, uintptr, int32) {
	var (
		pwdLen uint32
		pwdPtr unsafe.Pointer
		item   uintptr
		status int32
	)
	if withData {
		status = v.api.findGenericPassword(0, lenU32(key), unsafe.StringData(key), lenU32(v.name), unsafe.StringData(v.name), &pwdLen, &pwdPtr, &item)
	} else {
		status = v.api.findGenericPassword(0, lenU32(key), unsafe.StringData(key), lenU32(v.name), unsafe.StringData(v.name), nil, nil, &item)
	}
	runtime.KeepAlive(key)
	runtime.KeepAlive(v.name)
	return keychainPassword{ptr: pwdPtr, length: int(pwdLen)}, item, status
}

func (v *DarwinKeychainVault) release(pwd keychainPassword, item uintptr) {
	if pwd.ptr != nil {
		v.api.itemFreeContent(nil, pwd.ptr)
	}
	if item != 0 {
		v.api.cfRelease(item)
	}
}

// updateItem updates the stored value if the item exists and differs.
func (v *DarwinKeychainVault) updateItem(key string, data []byte) int32 {
	pwd, item, status := v.find(key, true)
	if status == errSecSuccess {
		current := unsafe.Slice((*byte)(pwd.ptr), pwd.length)
		if pwd.ptr == nil || !bytes.Equal(current, data) {
			status = v.api.itemModify(item, nil, lenU32(data), unsafe.SliceData(data))
		}
	}
	v.release(pwd, item)
	return status
}

func (v *DarwinKeychainVault) createItem(key string, data []byte, access uintptr, item *uintptr) int32 {
	attrs := [3]secKeychainAttribute{
		{Tag: kSecLabelItemAttr, Length: lenU32(v.name), Data: unsafe.StringData(v.name)},
		{Tag: kSecAccountItemAttr, Length: lenU32(v.name), Data: unsafe.StringData(v.name)},
		{Tag: kSecServiceItemAttr, Length: lenU32(key), Data: unsafe.StringData(key)},
	}
	list := secKeychainAttributeList{Count: uint32(len(attrs)), Attr: &attrs[0]}
	status := v.api.itemCreateFromContent(kSecGenericPasswordItemClass, &list, lenU32(data), unsafe.SliceData(data), 0, access, item)
	runtime.KeepAlive(&attrs)
	runtime.KeepAlive(key)
	runtime.KeepAlive(v.name)
	runtime.KeepAlive(data)
	return status
}

// createAccessWithUID creates an access object that grants everything to
// processes running as the given uid.
//
// Based on a modification of MyMakeUidAccess at
// https://opensource.apple.com/source/mDNSResponder/mDNSResponder-1310.80.1/mDNSMacOSX/PreferencePane/BonjourPrefTool/BonjourPrefTool.m
// which is licensed under Apache 2.0
func (api *keychainAPI) createAccessWithUID(uid uint32, access *uintptr) int32 {
	// make the "uid/gid" ACL subject; this is a CSSM_LIST_ELEMENT chain
	selector := cssmACLProcessSubjectSelector{
		Version: cssmACLProcessSelectorCurrentVersion,
		Mask:    cssmACLMatchUID,
		UID:     uid,
	}
	subject2 := cssmListElement{
		Word: cssmData{
			Length: unsafe.Sizeof(selector),
			Data:   (*byte)(unsafe.Pointer(&selector)),
		},
	}
	subject1 := cssmListElement{
		Next:        &subject2,
		WordID:      cssmACLSubjectTypeProcess,
		ElementType: cssmListElementWordID,
	}

	// rights granted
	rights := [1]uint32{cssmACLAuthorizationAny}

	owner := cssmACLOwnerPrototype{
		TypedSubject: cssmList{Head: &subject1, Tail: &subject2},
	}
	acls := cssmACLEntryInfo{
		EntryPublicInfo: cssmACLEntryPrototype{
			TypedSubject:  cssmList{Head: &subject1, Tail: &subject2},
			Authorization: cssmAuthorizationGroup{NumberOfAuthTags: uint32(len(rights)), AuthTags: &rights[0]},
		},
	}

	status := api.accessCreate(&owner, 1, &acls, access)
	runtime.KeepAlive(&selector)
	runtime.KeepAlive(&subject1)
	runtime.KeepAlive(&subject2)
	runtime.KeepAlive(&rights)
	runtime.KeepAlive(&owner)
	runtime.KeepAlive(&acls)
	return status
}

// statusToError converts OSStatus into Go error
func (api *keychainAPI) statusToError(status int32) error {
	if status == errSecSuccess {
		return nil
	}
	return &OSStatusError{
		status:  int(status),
		message: api.statusMessage(status),
	}
}

func (api *keychainAPI) statusMessage(status int32) string {
	s := api.copyErrorMessage(status, 0)
	if s == 0 {
		return "unknown error"
	}
	defer api.cfRelease(s)

	// UTF-8 needs at most 4 bytes per UTF-16 code unit, plus the NUL terminator.
	buf := make([]byte, api.cfStringGetLength(s)*4+1)
	if !api.cfStringGetCString(s, &buf[0], len(buf), kCFStringEncodingUTF8) {
		return "unknown error"
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf)
}

// OSStatusError is an error type that can be returned by Darwin systems when interacting with the keychain.
type OSStatusError struct {
	status  int
	message string
}

func (o *OSStatusError) Error() string {
	return fmt.Sprintf("%d: %s", o.status, o.message)
}
