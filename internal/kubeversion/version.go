package kubeversion

import (
	"fmt"
	"strconv"
	"strings"
)

type Version struct {
	Major int
	Minor int
	Patch int
}

func Parse(value string) (Version, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(value), "v")
	parts := strings.Split(clean, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("invalid Kubernetes version %q (expected major.minor or major.minor.patch)", value)
	}
	numbers := make([]int, 3)
	for i, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return Version{}, fmt.Errorf("invalid Kubernetes version %q (expected numeric components)", value)
		}
		numbers[i] = number
	}
	if numbers[0] != 1 {
		return Version{}, fmt.Errorf("unsupported Kubernetes major version %d", numbers[0])
	}
	return Version{Major: numbers[0], Minor: numbers[1], Patch: numbers[2]}, nil
}

func (v Version) AtLeast(other Version) bool {
	if v.Major != other.Major {
		return v.Major > other.Major
	}
	if v.Minor != other.Minor {
		return v.Minor > other.Minor
	}
	return v.Patch >= other.Patch
}

func (v Version) String() string {
	if v.Patch > 0 {
		return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

func MustParse(value string) Version {
	version, err := Parse(value)
	if err != nil {
		panic(err)
	}
	return version
}
