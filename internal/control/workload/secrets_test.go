package workload

import (
	"math"
	"strings"
	"testing"

	"github.com/coollabsio/sentinel/internal/protocol/controlv1"
)

func secretsRequest(secrets ...*controlv1.WorkloadSecret) *controlv1.WorkloadDeployRequest {
	return &controlv1.WorkloadDeployRequest{
		Name:    "coolify-web",
		Labels:  []*controlv1.WorkloadLabel{workloadLabel(revisionLabel, "7")},
		Secrets: secrets,
	}
}

func secret(uid, gid, mode *uint32) *controlv1.WorkloadSecret {
	return &controlv1.WorkloadSecret{Key: "db_password", Value: "hunter2", Uid: uid, Gid: gid, Mode: mode}
}

func secretOption(t *testing.T, secret *controlv1.WorkloadSecret) (string, error) {
	t.Helper()
	args, err := secretMountArgs(secretsRequest(secret))
	if err != nil {
		return "", err
	}
	assertEqual(t, args[0], "--secret")
	option, ok := strings.CutPrefix(args[1], secretName("coolify-web", "7", "db_password"))
	if !ok {
		t.Fatal(args[1])
	}
	return option, nil
}

func TestMountsASecretWithThePodmanDefaultsWithoutOwnerOrMode(t *testing.T) {
	option, err := secretOption(t, secret(nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, option, ",type=mount,target=db_password")
}

func TestPassesEachOwnerAndModeField(t *testing.T) {
	for _, test := range []struct {
		secret *controlv1.WorkloadSecret
		want   string
	}{
		{secret(ptr(uint32(1000)), nil, nil), ",type=mount,target=db_password,uid=1000"},
		{secret(nil, ptr(uint32(0)), nil), ",type=mount,target=db_password,gid=0"},
		{secret(nil, nil, ptr(uint32(0o400))), ",type=mount,target=db_password,mode=0400"},
		{secret(ptr(uint32(2_147_483_647)), ptr(uint32(1000)), ptr(uint32(0o777))), ",type=mount,target=db_password,uid=2147483647,gid=1000,mode=0777"},
		{secret(nil, nil, ptr(uint32(0))), ",type=mount,target=db_password,mode=0000"},
	} {
		option, err := secretOption(t, test.secret)
		if err != nil {
			t.Fatal(err)
		}
		assertEqual(t, option, test.want)
	}
}

func TestRejectsAnOwnerOrModeOutOfRange(t *testing.T) {
	_, err := secretOption(t, secret(ptr(uint32(2_147_483_648)), nil, nil))
	assertError(t, err, "The uid of the secret db_password is invalid.")
	_, err = secretOption(t, secret(nil, ptr(uint32(math.MaxUint32)), nil))
	assertError(t, err, "The gid of the secret db_password is invalid.")
	_, err = secretOption(t, secret(nil, nil, ptr(uint32(0o1000))))
	assertError(t, err, "The mode of the secret db_password is invalid.")
}

func TestKeepsTheSecretNameWhenOwnerOrModeChange(t *testing.T) {
	plain, err := secretMountArgs(secretsRequest(secret(nil, nil, nil)))
	if err != nil {
		t.Fatal(err)
	}
	owned, err := secretMountArgs(secretsRequest(secret(ptr(uint32(1)), ptr(uint32(2)), ptr(uint32(0o400)))))
	if err != nil {
		t.Fatal(err)
	}
	assertEqual(t, strings.Split(plain[1], ",")[0], strings.Split(owned[1], ",")[0])
}
