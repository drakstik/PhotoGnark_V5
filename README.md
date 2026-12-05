# PhotoGnark_V5
We must fight against clanker-generated images. This is an attempt to use clankers to helps us define secure-cameras, as well as complete the PhotoProof scheme for commercial purpose.

We do not make any cryptographic guarantees, so please go ahead and try to find plot-holes in our story, and share your thoughts!

# Understanding PhotoGnark
PhotoGnark allows you to quickly generate and verify *quasi-proofs* of provenance for an image, even after it has been edited.

We say it's a *quasi-proof* because of the lack of a secure camera in our tech stack. If you know where we can find a secure camera that can run open-sourced this code, please reach out lol.

To best understand PhotoGnark, we must understand a few terms that are specific to Gnark:
- "in-circuit" functions vs "out-of-circtuit" functions
- The `gnark-crypto` package vs `gnark` package
- `fr.Element` vs `frontend.Variable`
- BN254 scalar field and its elements
- What is a *Witness*?
- What is a *Proof* and how do we verify it?

We will then go through examples of how these terms are used in the code, to further cement our understanding of these terms.

### 1. What are "in-circuit" and "out-of-circuit" functions?

An out-of-circuit function is a typical function in Golang. The functions in this project only deal with Go numbers or Go bytes, and their arrays. These numbers/bytes represent RGB pixel values, x/y locations in a 2D array, hashed values or arrays, degrees, etc... which are typical arythmetic functions. These numbers/bytes can be added, multiplied, divided, modulod, byte-shifted, and other arithmatic functions. Nothing fancy, just math so far. This is what we mean when we say an out-of-circtui function. It's a math function that is written in normal Golang. 

Gnark introduces the concept of a scalar field, which can be thought of as a function that assigns points (scalar values) to a region in space. Specifically, we use the BN254 scalar field. It's scalar because it does not give a direction to every point, just a magnitude. 

Officially, *the BN254 scalar field (\(\mathbb{F}_{r}\)) is the prime finite field whose modulus r equals the prime order of the pairing subgroups on the BN254 elliptic curve.* 

But this definition is confusing and we won't spend too much time on it.

Here's all you need to know about the BN254 scalar field in Gnark:
- A scalar field is a function that assigns a single number (a scalar) to every point in a region of space. Unlike a vector field, it does NOT give each point a direction, only a magnitude.
- Every "field" in Gnark is called `Fr`, and BN254 is one of many fields. It's called BN254 scalar field because all arithmetic functions applied on that field wraps module r = 254-bit prime (a very big prime number).
- In Gnark, the elements/values/variables on the BN254 scalar field are abastracted as `frontend.Variable` inside circuits ("circuits" are Gnark's word for arithmetic assertion functions compiled on the BN254 field).
- In Gnark-Crypto, the values on the BN254 scalar field handles arythmentics outside circuits with concrete Go types called `fr.Element`.
- Because gnark separates circuit compilation from witness evaluation, the two environments use distinct packages (`gnark` vs `gnark-crypto`) and APIs (`frontend.Variable` vs `fr.Element`). The gnark-crypto's fr.Element is a concrete 254-bit Montgomery integer and can be read by anyone, while gnark's frontend.Variable can be a secret or a public in-circuit variable.

### 2. Example of "in-circuit" (gnark) vs "out-of-circuit" (gnark-crypto) functions

Let's look at 2 example functions:
1. a "pixel-packing" function 
2. an image hashing function

Both these functions can be written using gnark-crypto or gnark APIs, but only the gnark API allows for ZK Proof Generation and ZK Verifications, as described in the PhotoProof scheme.