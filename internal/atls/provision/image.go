package provision

import "errors"

// ErrNotTheImage is returned when an image archive does not hold the image named by the digest it
// is asked for, or holds it with content that does not match that digest.
var ErrNotTheImage = errors.New("the archive is not the image named by the digest")
