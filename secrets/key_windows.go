package secrets

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkKeyPermissions(f *os.File) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect encryption key ACL: %w", err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("inspect encryption key principal: %w", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	allowed := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(user.User.Sid) || sid.Equals(system) || sid.Equals(admins))
	}
	owner, _, err := sd.Owner()
	if err != nil || !allowed(owner) {
		return fmt.Errorf("encryption key owner is not trusted: %w", ErrInvalid)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("encryption key requires a restrictive ACL: %w", ErrInvalid)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err = windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("inspect encryption key ACE: %w", err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("unsupported encryption key ACL entry: %w", ErrInvalid)
		}
		// Windows embeds a variable-sized SID at the ACCESS_ALLOWED_ACE tail.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !allowed(sid) && ace.Mask != 0 {
			return fmt.Errorf("encryption key ACL grants another principal access: %w", ErrInvalid)
		}
	}
	return nil
}
