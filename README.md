# Applied cryptography project
TITLE: Length extension attack on Flickr-like server

TRACK: Code breaking (B)

GITHUB: https://github.com/KrzysztofLembryk

PROBLEM:
Systems that protect message by computing MAC H(k || m) think they are secure, but they aren't. The main idea of this approach is that only someone who knows the key can make a valid tag, therefore having secure private key stored somewhere should make our messages safe. But this fails because the tag is also in hash's internal state. An attacker who sees a message and its tag can continue the hash from that state, append extra data, and produce a valid tag for the longer message without knowing the key.
   TARGET: locally running, myself coded server, it checks tags of the form H(k || m), using a random secret key created at startup. It imitates how the Flickr API handled requests in 2009.
   ATTACK: attacker knows one valid message and its tag but not the key
   PRIMARY SOURCES: https://vnhacker.substack.com/p/flickrs-api-signature-forgery

CORE:
- SHA-256 written by me from the specification
- vulnerable server which verifies H(K || M) (based on flickr server)
- attack script
- fix for this vulnerability (HMAC)
- one bash script that reproduces the results

EVALUATION:
   TESTS:
    - my implementation of SHA-256 tested on standard tests
    - incorrect, tampered messages tests: wrong tags, bad lengths etc. these messages should be rejected
   ATTACKS:
    - length extension attack on vulnerable server
    - the same attack but on server which uses HMAC
   EXPERIMENTS:
    - don't know yet

REFERENCES:
- https://vnhacker.substack.com/p/flickrs-api-signature-forgery
- https://scispace.com/papers/flickr-s-api-signature-forgery-vulnerability-1stg64p9qr
- https://en.wikipedia.org/wiki/Length_extension_attack
- https://blogs.jsmon.sh/what-is-length-extension-attack-ways-to-exploit-examples-and-impact/
