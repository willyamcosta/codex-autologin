package auth

import "context"

func (f *Flow) requestedPasswordChange(ctx context.Context) (passwordChangeKind, error) {
	if state, ok := f.protocol.clientAuthSessionFromCookie(); ok && state.PostLoginAddPassword {
		return passwordChangeAdd, nil
	}
	if !f.protocol.passwordSetupRequested || f.passwordVerified {
		return passwordChangeReset, nil
	}
	state, err := f.protocol.fetchClientAuthSession(ctx, f.continueURL)
	if err != nil {
		return "", err
	}
	if state.PostLoginAddPassword {
		return passwordChangeAdd, nil
	}
	return passwordChangeReset, nil
}
