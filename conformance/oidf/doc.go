// Package oidf runs session as a relying party against the OpenID Foundation conformance suite's own server (`just test-oidf`,
// decision 0056). The suite plays the issuer and answers with good and with hostile responses; the test drives the sign-in, the
// refresh and the logouts and asserts what session did. A local run is not a certification.
package oidf
