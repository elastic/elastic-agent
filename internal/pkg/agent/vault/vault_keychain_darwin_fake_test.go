// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build darwin

package vault

import (
	"context"
	"errors"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

// fakeKeychain is an in-memory stand-in for the Security framework functions
// the vault calls. It lets the vault logic be exercised on every branch
// without touching a real keychain (the vault always targets the System
// keychain, which needs root). It also tracks every reference handed out so
// the tests can verify nothing is leaked.
type fakeKeychain struct {
	items  map[string]*fakeKeychainItem // keyed by service and account
	byRef  map[uintptr]*fakeKeychainItem
	nextID uintptr

	// outstanding counts references (items, access objects, strings) handed
	// out and not yet released with CFRelease; pwdOut does the same for
	// password buffers and SecKeychainItemFreeContent.
	outstanding map[uintptr]int
	pwdOut      int

	// status overrides; zero means behave normally.
	domainStatus int32
	modifyStatus int32
	createStatus int32
	deleteStatus int32
	accessStatus int32
	findStatus   int32
	// findQueue statuses are returned, one per call, before normal lookups.
	findQueue []int32

	// message behaviour for statusMessage
	noMessage    bool
	cstringFails bool
	noNUL        bool

	// observations
	domain       int32
	modifyCalls  int
	createCalls  int
	accessUIDs   []uint32
	createdAttrs []secKeychainAttribute
	messages     map[uintptr]string
}

type fakeKeychainItem struct {
	service, account string
	data             []byte
	ref              uintptr
}

func newFakeKeychain(t *testing.T) *fakeKeychain {
	t.Helper()
	f := &fakeKeychain{
		items:       map[string]*fakeKeychainItem{},
		byRef:       map[uintptr]*fakeKeychainItem{},
		outstanding: map[uintptr]int{},
		messages:    map[uintptr]string{},
		nextID:      0x1000,
	}
	t.Cleanup(func() {
		for ref, n := range f.outstanding {
			require.Zerof(t, n, "reference %#x was not released", ref)
		}
		require.Zero(t, f.pwdOut, "password buffer was not freed")
	})
	return f
}

func (f *fakeKeychain) newRef() uintptr {
	f.nextID += 0x10
	return f.nextID
}

func (f *fakeKeychain) seed(service, account string, data []byte) *fakeKeychainItem {
	it := &fakeKeychainItem{service: service, account: account, data: append([]byte(nil), data...), ref: f.newRef()}
	f.items[service+"\x00"+account] = it
	f.byRef[it.ref] = it
	return it
}

func fakeString(p *byte, n uint32) string {
	if n == 0 {
		return ""
	}
	return string(unsafe.Slice(p, n))
}

func (f *fakeKeychain) api() *keychainAPI {
	return &keychainAPI{
		setPreferenceDomain: func(domain int32) int32 {
			f.domain = domain
			return f.domainStatus
		},
		findGenericPassword: func(_ uintptr, serviceLen uint32, service *byte, accountLen uint32, account *byte, pwdLen *uint32, pwd *unsafe.Pointer, item *uintptr) int32 {
			if len(f.findQueue) > 0 {
				status := f.findQueue[0]
				f.findQueue = f.findQueue[1:]
				return status
			}
			if f.findStatus != 0 {
				return f.findStatus
			}
			it, ok := f.items[fakeString(service, serviceLen)+"\x00"+fakeString(account, accountLen)]
			if !ok {
				return errSecItemNotFound
			}
			if item != nil {
				*item = it.ref
				f.outstanding[it.ref]++
			}
			if pwdLen != nil && pwd != nil {
				*pwdLen = lenU32(it.data)
				if len(it.data) == 0 {
					// the real API returns no buffer for an empty password
					*pwd = nil
				} else {
					*pwd = unsafe.Pointer(&it.data[0])
					f.pwdOut++
				}
			}
			return errSecSuccess
		},
		itemFreeContent: func(_ unsafe.Pointer, data unsafe.Pointer) int32 {
			if data != nil {
				f.pwdOut--
			}
			return errSecSuccess
		},
		itemModify: func(item uintptr, _ unsafe.Pointer, length uint32, data *byte) int32 {
			f.modifyCalls++
			if f.modifyStatus != 0 {
				return f.modifyStatus
			}
			f.byRef[item].data = append([]byte(nil), unsafe.Slice(data, length)...)
			return errSecSuccess
		},
		itemCreateFromContent: func(class uint32, attrs *secKeychainAttributeList, length uint32, data *byte, keychain uintptr, access uintptr, item *uintptr) int32 {
			f.createCalls++
			if f.createStatus != 0 {
				return f.createStatus
			}
			list := unsafe.Slice(attrs.Attr, attrs.Count)
			f.createdAttrs = append([]secKeychainAttribute(nil), list...)
			var service, account string
			for _, a := range list {
				switch a.Tag {
				case kSecServiceItemAttr:
					service = fakeString(a.Data, a.Length)
				case kSecAccountItemAttr:
					account = fakeString(a.Data, a.Length)
				}
			}
			it := f.seed(service, account, unsafe.Slice(data, length))
			*item = it.ref
			f.outstanding[it.ref]++
			return errSecSuccess
		},
		itemDelete: func(item uintptr) int32 {
			if f.deleteStatus != 0 {
				return f.deleteStatus
			}
			it := f.byRef[item]
			delete(f.items, it.service+"\x00"+it.account)
			delete(f.byRef, item)
			return errSecSuccess
		},
		accessCreate: func(owner *cssmACLOwnerPrototype, aclCount uint32, acls *cssmACLEntryInfo, access *uintptr) int32 {
			if f.accessStatus != 0 {
				return f.accessStatus
			}
			// owner, ACL subject: process subject whose second element carries the selector
			subject := owner.TypedSubject.Head
			selector := (*cssmACLProcessSubjectSelector)(unsafe.Pointer(subject.Next.Word.Data))
			f.accessUIDs = append(f.accessUIDs, selector.UID)
			if aclCount != 1 || acls.EntryPublicInfo.Authorization.NumberOfAuthTags != 1 {
				return -1
			}
			*access = f.newRef()
			f.outstanding[*access]++
			return errSecSuccess
		},
		copyErrorMessage: func(status int32, _ uintptr) uintptr {
			if f.noMessage {
				return 0
			}
			ref := f.newRef()
			f.outstanding[ref]++
			f.messages[ref] = "fake message"
			return ref
		},
		cfRelease: func(ref uintptr) {
			f.outstanding[ref]--
		},
		cfStringGetLength: func(s uintptr) int {
			return len(f.messages[s])
		},
		cfStringGetCString: func(s uintptr, buf *byte, size int, _ uint32) bool {
			if f.cstringFails {
				return false
			}
			out := unsafe.Slice(buf, size)
			n := copy(out, f.messages[s])
			if f.noNUL {
				// fill the rest so that the buffer holds no NUL terminator
				for i := n; i < size; i++ {
					out[i] = 'x'
				}
			} else {
				out[n] = 0
			}
			return true
		},
	}
}

func newFakeVault(t *testing.T) (*DarwinKeychainVault, *fakeKeychain) {
	t.Helper()
	f := newFakeKeychain(t)
	return &DarwinKeychainVault{name: "entry", api: f.api()}, f
}

// withMaxValueLen lowers the largest accepted length for the test.
func withMaxValueLen(t *testing.T, n uint64) {
	t.Helper()
	old := maxValueLen
	maxValueLen = n
	t.Cleanup(func() { maxValueLen = old })
}

var errTooLarge = "keychain value too large"

func TestNewDarwinKeyChainVault(t *testing.T) {
	t.Run("selects the system keychain", func(t *testing.T) {
		f := newFakeKeychain(t)
		withLoadAPI(t, func() (*keychainAPI, error) { return f.api(), nil })

		v, err := NewDarwinKeyChainVault(context.Background(), Options{entryName: "name"})
		require.NoError(t, err)
		require.Equal(t, kSecPreferencesDomainSystem, f.domain)
		require.Equal(t, "name", v.name)
		require.NoError(t, v.Close())
	})

	t.Run("api fails to load", func(t *testing.T) {
		withLoadAPI(t, func() (*keychainAPI, error) { return nil, errors.New("no api") })

		_, err := NewDarwinKeyChainVault(context.Background(), Options{})
		require.ErrorContains(t, err, "could not open keychain: no api")
	})

	t.Run("system keychain cannot be selected", func(t *testing.T) {
		f := newFakeKeychain(t)
		f.domainStatus = -50
		withLoadAPI(t, func() (*keychainAPI, error) { return f.api(), nil })

		_, err := NewDarwinKeyChainVault(context.Background(), Options{})
		require.ErrorContains(t, err, "could not open keychain: -50: fake message")
	})
}

func withLoadAPI(t *testing.T, fn func() (*keychainAPI, error)) {
	t.Helper()
	old := loadAPI
	loadAPI = fn
	t.Cleanup(func() { loadAPI = old })
}

func TestFakeVaultSet(t *testing.T) {
	ctx := context.Background()

	t.Run("creates a missing item owned by root", func(t *testing.T) {
		v, f := newFakeVault(t)
		require.NoError(t, v.Set(ctx, "key", []byte("secret")))

		require.Equal(t, 1, f.createCalls)
		require.Equal(t, []uint32{0}, f.accessUIDs)
		require.Equal(t, []byte("secret"), f.items["key\x00entry"].data)
		// label and account are the entry name, service is the key
		require.Len(t, f.createdAttrs, 3)
		require.Equal(t, kSecLabelItemAttr, f.createdAttrs[0].Tag)
		require.Equal(t, kSecAccountItemAttr, f.createdAttrs[1].Tag)
		require.Equal(t, kSecServiceItemAttr, f.createdAttrs[2].Tag)
	})

	t.Run("updates an existing item", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("old"))
		require.NoError(t, v.Set(ctx, "key", []byte("new")))

		require.Equal(t, 1, f.modifyCalls)
		require.Zero(t, f.createCalls)
		require.Equal(t, []byte("new"), f.items["key\x00entry"].data)
	})

	t.Run("does not rewrite an unchanged item", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("same"))
		require.NoError(t, v.Set(ctx, "key", []byte("same")))

		require.Zero(t, f.modifyCalls)
		require.Zero(t, f.createCalls)
	})

	t.Run("updates an item that holds an empty value", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", nil)
		require.NoError(t, v.Set(ctx, "key", []byte("value")))

		require.Equal(t, 1, f.modifyCalls)
		require.Equal(t, []byte("value"), f.items["key\x00entry"].data)
	})

	t.Run("update fails", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("old"))
		f.modifyStatus = -61
		require.ErrorContains(t, v.Set(ctx, "key", []byte("new")), "-61: fake message")
	})

	t.Run("lookup fails", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.findStatus = -25293
		require.ErrorContains(t, v.Set(ctx, "key", []byte("new")), "-25293: fake message")
		require.Zero(t, f.createCalls)
	})

	t.Run("access object cannot be created", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.accessStatus = -108
		require.ErrorContains(t, v.Set(ctx, "key", []byte("new")), "-108: fake message")
		require.Zero(t, f.createCalls)
	})

	t.Run("item cannot be created", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.createStatus = -25308
		require.ErrorContains(t, v.Set(ctx, "key", []byte("new")), "-25308: fake message")
	})

	t.Run("item appears between lookup and create", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("other writer"))
		f.findQueue = []int32{errSecItemNotFound} // first lookup misses it
		f.createStatus = errSecDuplicateItm
		require.NoError(t, v.Set(ctx, "key", []byte("mine")))

		require.Equal(t, []byte("mine"), f.items["key\x00entry"].data)
	})

	t.Run("value too large", func(t *testing.T) {
		v, _ := newFakeVault(t)
		withMaxValueLen(t, 4)
		require.EqualError(t, v.Set(ctx, "key", []byte("12345")), errTooLarge)
	})
}

func TestFakeVaultGet(t *testing.T) {
	ctx := context.Background()

	t.Run("returns a copy of the value", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("secret"))

		got, err := v.Get(ctx, "key")
		require.NoError(t, err)
		require.Equal(t, []byte("secret"), got)

		// the result must not alias the keychain's buffer
		got[0] = 'X'
		require.Equal(t, []byte("secret"), f.items["key\x00entry"].data)
	})

	t.Run("empty value", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", nil)

		got, err := v.Get(ctx, "key")
		require.NoError(t, err)
		require.NotNil(t, got)
		require.Empty(t, got)
	})

	t.Run("missing", func(t *testing.T) {
		v, _ := newFakeVault(t)
		_, err := v.Get(ctx, "key")
		require.ErrorContains(t, err, "-25300: fake message")
	})

	t.Run("value too large", func(t *testing.T) {
		v, _ := newFakeVault(t)
		withMaxValueLen(t, 2)
		_, err := v.Get(ctx, "key")
		require.EqualError(t, err, errTooLarge)
	})
}

func TestFakeVaultExists(t *testing.T) {
	ctx := context.Background()

	t.Run("present", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("secret"))

		ok, err := v.Exists(ctx, "key")
		require.NoError(t, err)
		require.True(t, ok)
	})

	t.Run("absent", func(t *testing.T) {
		v, _ := newFakeVault(t)
		ok, err := v.Exists(ctx, "key")
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("lookup fails", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.findStatus = -25293
		ok, err := v.Exists(ctx, "key")
		require.ErrorContains(t, err, "-25293: fake message")
		require.False(t, ok)
	})

	t.Run("key too large", func(t *testing.T) {
		v, _ := newFakeVault(t)
		withMaxValueLen(t, 2)
		ok, err := v.Exists(ctx, "key")
		require.EqualError(t, err, errTooLarge)
		require.False(t, ok)
	})
}

func TestFakeVaultRemove(t *testing.T) {
	ctx := context.Background()

	t.Run("removes the item", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("secret"))
		require.NoError(t, v.Remove(ctx, "key"))
		require.Empty(t, f.items)
	})

	t.Run("missing", func(t *testing.T) {
		v, _ := newFakeVault(t)
		require.ErrorContains(t, v.Remove(ctx, "key"), "-25300: fake message")
	})

	t.Run("delete fails", func(t *testing.T) {
		v, f := newFakeVault(t)
		f.seed("key", "entry", []byte("secret"))
		f.deleteStatus = -25243
		require.ErrorContains(t, v.Remove(ctx, "key"), "-25243: fake message")
		require.Len(t, f.items, 1)
	})

	t.Run("key too large", func(t *testing.T) {
		v, _ := newFakeVault(t)
		withMaxValueLen(t, 2)
		require.EqualError(t, v.Remove(ctx, "key"), errTooLarge)
	})
}

func TestStatusMessage(t *testing.T) {
	t.Run("success is no error", func(t *testing.T) {
		f := newFakeKeychain(t)
		require.NoError(t, f.api().statusToError(errSecSuccess))
	})

	t.Run("message is the text up to the NUL", func(t *testing.T) {
		f := newFakeKeychain(t)
		err := f.api().statusToError(-25300)
		var osErr *OSStatusError
		require.ErrorAs(t, err, &osErr)
		require.Equal(t, "-25300: fake message", err.Error())
	})

	t.Run("no message for the status", func(t *testing.T) {
		f := newFakeKeychain(t)
		f.noMessage = true
		require.EqualError(t, f.api().statusToError(-1), "-1: unknown error")
	})

	t.Run("message cannot be converted", func(t *testing.T) {
		f := newFakeKeychain(t)
		f.cstringFails = true
		require.EqualError(t, f.api().statusToError(-1), "-1: unknown error")
	})

	t.Run("buffer without a terminator", func(t *testing.T) {
		f := newFakeKeychain(t)
		f.noNUL = true
		err := f.api().statusToError(-1)
		require.ErrorContains(t, err, "-1: fake message")
	})
}

func TestOpenKeychainAPIFailures(t *testing.T) {
	setPaths := func(t *testing.T, security, coreFoundation string) {
		t.Helper()
		oldSec, oldCF := securityFrameworkPath, coreFoundationFrameworkPath
		securityFrameworkPath, coreFoundationFrameworkPath = security, coreFoundation
		t.Cleanup(func() { securityFrameworkPath, coreFoundationFrameworkPath = oldSec, oldCF })
	}

	t.Run("Security.framework is missing", func(t *testing.T) {
		setPaths(t, "/does/not/exist/Security", coreFoundationFrameworkPath)
		api, err := openKeychainAPI()
		require.Nil(t, api)
		require.ErrorContains(t, err, "could not load Security.framework")
	})

	t.Run("CoreFoundation.framework is missing", func(t *testing.T) {
		setPaths(t, securityFrameworkPath, "/does/not/exist/CoreFoundation")
		api, err := openKeychainAPI()
		require.Nil(t, api)
		require.ErrorContains(t, err, "could not load CoreFoundation.framework")
	})

	t.Run("a function is missing from the library", func(t *testing.T) {
		// CoreFoundation has none of the SecKeychain* functions, so registering
		// them panics, which must come back as an error.
		setPaths(t, coreFoundationFrameworkPath, coreFoundationFrameworkPath)
		api, err := openKeychainAPI()
		require.Nil(t, api)
		require.ErrorContains(t, err, "could not load keychain functions")
	})

	t.Run("loadKeychainAPI is memoized", func(t *testing.T) {
		first, err := loadKeychainAPI()
		require.NoError(t, err)
		second, err := loadKeychainAPI()
		require.NoError(t, err)
		require.Same(t, first, second)
	})
}
