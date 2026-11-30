/// Computes SHA-3 hashes of arbitrary data using a native implementation.
/// Standards: NIST FIPS PUB 202
/// License: $(LINK2 https://www.boost.org/LICENSE_1_0.txt, Boost License 1.0)
/// Authors: $(LINK2 https://github.com/dd86k, dd86k)
module sha3d;

/// Version string of sha3-d that can be used for printing purposes.
public enum SHA3D_VERSION_STRING = "1.2.6";

private import std.digest;
private import core.bitop : rol, bswap;

version (SHA3D_Trace)
    private import std.stdio;

// DMD lacks vector shift operators, so vector rotations go through
// SSE2 shift instructions instead.
version (DigitalMars) version (D_SIMD)
    private import core.simd : __simd_ib, XMM;

/// Lane type, constants, and nominal round count of Keccak-p for a width.
private template KeccakParams(uint width)
{
    // NOTE: Type selection
    //
    //       The b (input bits) parameter determines w (width in bits):
    //
    //       | b | 25 | 50 | 100 | 200 | 400 | 800 | 1600 | (state size)
    //       | w |  1 |  2 |   4 |   8 |  16 |  32 |   64 | (word size)
    //       | l |  0 |  1 |   2 |   3 |   4 |   5 |    6 | (lane size)
    //
    //       The official Keccak Team XKCP package only covers down to 200.
    //       So, w=8:ubyte, w=16:ushort, w=32:uint, and w=64:ulong
    
    // NOTE: Rounds
    //
    //       FIPS 202 defines Keccak-p[b, nr] as the *last* nr rounds of
    //       Keccak-f[b], with round indices going from 12+2l-nr to 12+2l-1.
    //       So, reduced-round variants take RC constants from the end of
    //       the table. For example, Keccak-p[1600,12] (the TurboSHAKE and
    //       KangarooTwelve permutation) uses RC[12..24].
    //
    //       Extra rounds would be restarting from the end of the defined arrays:
    //       "the preceding rounds for KECCAK-p[1600, 30] are indexed by
    //       the integers from -6 to -1."
    //       While possible, not supported by any implementation.
    //
    //       The nominal number of rounds is 12+2l: 24 for b=1600,
    //       22 for b=800, 20 for b=400, 18 for b=200, 16 for b=100,
    //       14 for b=50, and 12 for b=25.
    
    static if (width >= 1600)
    {
        /// RC values for Keccak-p[1600]
        enum RC = [ // @suppress(dscanner.performance.enum_array_literal)
            0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
            0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
            0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
        ];
        /// Rho offsets for Keccak-p[1600]
        enum RHO = [ // @suppress(dscanner.performance.enum_array_literal)
             1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
            27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
        ];
        alias ktype = ulong; /// Lane type
        enum nominalRounds = 24; /// Nominal round count
    }
    else static if (width >= 800)
    {
        /// RC values for Keccak-p[800]
        enum RC = [ // @suppress(dscanner.performance.enum_array_literal)
            0x00000001, 0x00008082, 0x0000808A, 0x80008000,
            0x0000808B, 0x80000001, 0x80008081, 0x00008009,
            0x0000008A, 0x00000088, 0x80008009, 0x8000000A,
            0x8000808B, 0x0000008B, 0x00008089, 0x00008003,
            0x00008002, 0x00000080, 0x0000800A, 0x8000000A,
            0x80008081, 0x00008080, 0x80000001, 0x80008008
        ];
        /// Rho offsets for Keccak-p[800]
        enum RHO = [ // @suppress(dscanner.performance.enum_array_literal)
             1,  3,  6, 10, 15, 21, 28,  4, 13, 23,  2, 14,
            27,  9, 24,  8, 25, 11, 30, 18,  7, 29, 20, 12
        ];
        alias ktype = uint; /// Lane type
        enum nominalRounds = 22; /// Nominal round count
    }
    else static if (width >= 400)
    {
        /// RC values for Keccak-p[400]
        enum RC = [ // @suppress(dscanner.performance.enum_array_literal)
            0x0001, 0x8082, 0x808a, 0x8000,
            0x808b, 0x0001, 0x8081, 0x8009,
            0x008a, 0x0088, 0x8009, 0x000a,
            0x808b, 0x008b, 0x8089, 0x8003,
            0x8002, 0x0080, 0x800a, 0x000a,
            0x8081, 0x8080, 0x0001, 0x8008
        ];
        /// Rho offsets for Keccak-p[400]
        enum RHO = [ // @suppress(dscanner.performance.enum_array_literal)
            1,  3, 6, 10, 15,  5, 12, 4, 13,  7, 2, 14,
            11, 9, 8,  8,  9, 11, 14, 2,  7, 13, 4, 12
        ];
        alias ktype = ushort; /// Lane type
        enum nominalRounds = 20; /// Nominal round count
    }
    else static if (width >= 200)
    {
        /// RC values for Keccak-p[200]
        enum RC = [ // @suppress(dscanner.performance.enum_array_literal)
            0x01, 0x82, 0x8a, 0x00,
            0x8b, 0x01, 0x81, 0x09,
            0x8a, 0x88, 0x09, 0x0a,
            0x8b, 0x8b, 0x89, 0x03,
            0x02, 0x80, 0x0a, 0x0a,
            0x81, 0x80, 0x01, 0x08
        ];
        /// Rho offsets for Keccak-p[200]
        enum RHO = [ // @suppress(dscanner.performance.enum_array_literal)
            1, 3, 6, 2, 7, 5, 4, 4, 5, 7, 2, 6,
            3, 1, 0, 0, 1, 3, 6, 2, 7, 5, 4, 4,
        ];
        alias ktype = ubyte; /// Lane type
        enum nominalRounds = 18; /// Nominal round count
    }
    else
        static assert(0, "Unsupported width parameter");
    
    // KeccakRhoOffsets[i] = ((i+1)*(i+2)/2) % w;
    /// Pi lane indexes.
    enum PI = [ // @suppress(dscanner.performance.enum_array_literal)
        10,  7, 11, 17, 18, 3,  5, 16,  8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22,  9,  6, 1
    ];
}

/// True if KECCAKx supports this lane count and width with the current
/// compiler and target.
///
/// DMD only supports 128-bit SSE2 vectors (D_SIMD) with lanes of 16 bits
/// or more (e.g., 2 lanes for width 1600). GDC supports vector sizes enabled for
/// the target (e.g., 256-bit with -mavx2). LDC supports any size, splitting
/// vectors wider than the target allows.
public template isKECCAKxSupported(size_t lanes, uint width = 1600)
{
    private alias E = KeccakParams!width.ktype;
    static if (lanes < 2 || is(__vector(E[lanes])) == false)
        enum isKECCAKxSupported = false;
    else version (DigitalMars)
    {
        version (D_SIMD)
            enum isKECCAKxSupported = lanes * E.sizeof == 16 && E.sizeof >= 2;
        else
            enum isKECCAKxSupported = false;
    }
    else
        enum isKECCAKxSupported = true;
}

/// Rotates v left by n bits, or each element of v if it is a vector.
pragma(inline, true)
private T rotl(uint n, T)(T v)
{
    static if (is(T == __vector(E[N]), E, size_t N))
    {
        enum bits = E.sizeof * 8;
        static if (n % bits == 0)
            return v;
        else version (DigitalMars)
        {
            static if (E.sizeof == 8)
                return cast(T)__simd_ib(XMM.PSLLQ, v, n) |
                    cast(T)__simd_ib(XMM.PSRLQ, v, bits - n);
            else static if (E.sizeof == 4)
                return cast(T)__simd_ib(XMM.PSLLD, v, n) |
                    cast(T)__simd_ib(XMM.PSRLD, v, bits - n);
            else static if (E.sizeof == 2)
                return cast(T)__simd_ib(XMM.PSLLW, v, n) |
                    cast(T)__simd_ib(XMM.PSRLW, v, bits - n);
            else
                static assert(0, "DMD cannot rotate vectors of bytes");
        }
        else
            return (v << n) | (v >> (bits - n));
    }
    else
    {
        static if (n % (T.sizeof * 8) == 0)
            return v;
        else
            return rol(v, n);
    }
}

/// Applies one Keccak-p round with round constant rc to state st.
///
/// T is either the lane type or a vector of lanes from independent states.
pragma(inline, true)
private void keccakRound(uint width, T, E)(ref T[25] st, E rc)
{
    alias P = KeccakParams!width;
    T[5] bc = void;
    T t = void;
    
    // Theta
    static foreach (i; 0..5)
        bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    static foreach (i; 0..5)
    {
        t = bc[(i + 4) % 5] ^ rotl!1(bc[(i + 1) % 5]);
        static foreach (j; 0..25)
            static if (j % 5 == i)
                st[j] ^= t;
    }
    
    // Rho and Pi
    t = st[1];
    static foreach (i; 0..24)
    {{
        T tmp = st[P.PI[i]];
        st[P.PI[i]] = rotl!(P.RHO[i])(t);
        t = tmp;
    }}
    
    // Chi
    static foreach (j; 0..25)
        static if (j % 5 == 0)
        {
            static foreach (k; 0..5)
                bc[k] = st[j + k];
            static foreach (k; 0..5)
                st[j + k] ^= (~bc[(k + 1) % 5]) & bc[(k + 2) % 5];
        }
    
    // Iota
    T vrc = rc;
    st[0] ^= vrc;
}

/// Swaps the byte order of every lane in words.
version (BigEndian)
private void swapLanes(E)(E[] words)
{
    static if (E.sizeof >= 4)
    {
        foreach (ref E s; words)
            s = bswap(s);
    }
    else static if (E.sizeof == 2)
    {
        foreach (ref E s; words)
            s = cast(E)((s << 8) | (s >> 8));
    }
    // E.sizeof == 1: byte swap is a no-op
}

/// Sponge position, padding, and finish logic shared by KECCAK and KECCAKx.
///
/// The host struct provides rate, delim, shakeSize, digestSizeBytes, start,
/// transform, byteAt(i, lane), and extract(output, at, from, length).
private mixin template KeccakSponge(size_t lanes)
{
    static if (lanes == 1)
        private alias Digests = ubyte[digestSizeBytes];
    else
        private alias Digests = ubyte[digestSizeBytes][lanes];

    private size_t pt;   // Left-over sponge pointer, shared by all lanes
    static if (shakeSize)
    {
        private bool squeezing;   // XOF has been finalized and is squeezing
        private size_t squeezePos; // Byte offset into current squeeze block
    }

    /// Asserts that no data is fed once SHAKE started squeezing.
    private void checkAbsorbing()
    {
        static if (shakeSize)
            assert(squeezing == false,
                "Cannot put data once squeezing has started, call start() to reset.");
    }

    /// Marks the delimiter at the end of each message and the final padding bit.
    private void pad()
    {
        foreach (l; 0..lanes)
        {
            byteAt(pt, l) ^= delim;
            byteAt(rate - 1, l) ^= 0x80;
        }
    }

    /// Returns the digests, resetting the state for SHA-3 and continuing
    /// the output stream for SHAKE.
    private Digests spongeFinish()
    {
        Digests output = void;

        static if (shakeSize)
        {
            // First call pads and starts squeezing. Later calls continue
            // the stream so XOFs can be used as unbounded output generators.
            if (squeezing == false)
            {
                pad();
                squeezePos = rate; // Force a transform before the first byte
                squeezing = true;
            }

            size_t o;
            while (o < digestSizeBytes)
            {
                if (squeezePos >= rate)
                {
                    transform;
                    squeezePos = 0;
                }
                size_t take = rate - squeezePos;
                if (take > digestSizeBytes - o)
                    take = digestSizeBytes - o;
                extract(output, o, squeezePos, take);
                o += take;
                squeezePos += take;
            }
        }
        else // SHA-3
        {
            pad();
            transform;
            extract(output, 0, 0, digestSizeBytes);
        }

        version (SHA3D_Trace)
        {
            static if (__traits(hasMember, typeof(this), "verbose"))
                if (verbose) writeln("HASH=", toHexString!(LetterCase.lower)(output));
        }

        // Reset following the std.digest convention, also clearing
        // potentially sensitive data.
        static if (shakeSize == 0)
            start();

        return output;
    }
}

/// Template API SHA-3/SHAKE implementation using the Keccak function.
///
/// It is highly recommended to use the SHA3_224, SHA3_256, SHA3_384, SHA3_512,
/// SHAKE128, and SHAKE256 template aliases complying with NIST FIPS 202.
///
/// To use SHAKE256 with a different XOF digest size, define an alias as
/// `KECCAK!(256, 1024)` where 1024 is the output size in bits. For example,
/// a drop-in replacement for Git hashes could be defined as `KECCAK!(256, 160)`.
///
/// Otherwise, the structure template offers a few parameters, mainly
/// digest size (output size in bits), xof size (xof output size in bits, d parameter)
/// which overrides digest size if used, width (b parameter in bits),
/// and number of rounds in the transformation function.
///
/// By default, the SHA-3 delimiter (D parameter of 0x06) is used. If the
/// shake digest size parameter is used, the SHAKE delimiter is used (0x1f).
///
/// Examples:
/// ---
/// // Defines SHAKE128-512 XOF with Template API, OOP API, and helper function.
/// alias SHAKE128_512 = KECCAK!(128, 512);
/// alias SHAKE128_512Digest = WrapperDigest!SHAKE128_512;
/// auto shake128_512Of(T...)(T data) { return digest!(SHAKE128_512, T)(data); }
/// ---
///
/// Params:
///   digestSize = Digest size in bits.
///   shakeSize = SHAKE XOF digest size in bits, replacing digest size. Defaults to 0 for SHA-3.
///   width = Permutation size in bits, must be a multiple of 25 up to 1600. Defaults to 1600.
///   rounds = Number of rounds for transformation function. Defaults to 24.
///
/// For widths below 400, any digest size that is a multiple of 8 (and
/// smaller than half the width) is accepted; the standard FIPS 202 digest
/// sizes are only enforced for width >= 400.
///
/// With rounds set to 12, this matches the TurboSHAKE permutation
/// (Keccak-p[1600,12]). Since the default SHAKE delimiter (0x1f) is also
/// the default TurboSHAKE domain separation byte, KECCAK!(128, d, 1600, 12)
/// is TurboSHAKE128 and KECCAK!(256, d, 1600, 12) is TurboSHAKE256, both
/// with D=0x1f (RFC 9861). Other domain separation bytes, KangarooTwelve,
/// and cSHAKE are currently not supported.
///
/// Throws: No exceptions are thrown.
public struct KECCAK(uint digestSize, uint shakeSize = 0, uint width = 1600, size_t rounds = 24)
{
    version (SHA3D_Trace) {} else // logging gets difficult otherwise
    {
        @safe: @nogc: nothrow: pure:
    }
    
    static assert(width % 25 == 0,  "Width must be a multiple of 25.");
    static assert(width <= 1600,    "Width can't be over 1600 bits.");
    static assert(width >=  200,    "Widths under 200 bits are currently not supported.");
    static assert(rounds <= nominalRounds,
        "Can't have more rounds than the nominal count for this width.");
    static assert(rounds   >  0,    "Must have one or more rounds.");
    static assert(digestSize > 0,   "digestSize must be greater than zero.");
    static assert(digestSize * 2 < width,
        "Capacity (2 * digestSize) must be smaller than width.");
    
    private alias P = KeccakParams!width;
    alias ktype = P.ktype; /// Lane type for this width
    private enum nominalRounds = P.nominalRounds;
    
    /// RC constants.
    ///
    /// Keccak-p[b, nr] uses round indices 12+2l-nr to 12+2l-1, so
    /// reduced-round variants take the last constants, not the first.
    private immutable static ktype[rounds] K_RC = P.RC[nominalRounds - rounds..nominalRounds];
    
    static if (shakeSize)
    {
        static if (width >= 400)
        {
            static assert(digestSize == 128 || digestSize == 256,
                "SHAKE digest size must be 128 or 256 bits");
        }
        else
        {
            static assert(digestSize % 8 == 0,
                "For widths below 400, digest size must be a multiple of 8.");
        }
        static assert(shakeSize > 0,
            "SHAKE digest size must be higher than zero.");
        static assert(shakeSize % 8 == 0,
            "SHAKE digest size must be a multiple of 8.");
        private enum digestSizeBytes = shakeSize / 8; /// Digest size in bytes
    }
    else // SHA-3
    {
        static if (width >= 400)
        {
            static assert(digestSize == 224 || digestSize == 256 ||
                digestSize == 384 || digestSize == 512,
                "SHA-3 digest size must be 224, 256, 384, or 512 bits");
        }
        else
        {
            static assert(digestSize % 8 == 0,
                "For widths below 400, digest size must be a multiple of 8.");
        }
        private enum digestSizeBytes = digestSize / 8; /// Digest size in bytes
    }
    
    /// Block size in bits as required for HMAC.
    ///
    /// It is calculated using: width - digestSize * 2.
    enum blockSize = width - digestSize * 2;
    
    //  ..00: Reserved
    //  ..01: SHA-3
    //  ..11: RawSHAKE
    //  1111: SHAKE
    private enum delim = shakeSize ? 0x1f : 0x06; /// Padding delimiter when finishing
    private enum capacity = width - blockSize; /// Capacity in bits
    private enum rate = (width - capacity) / 8; /// Sponge rate in bytes (width - capacity)
    private enum state8Size = width / 8; /// State size in bytes
    private enum stateSize = state8Size / ktype.sizeof;
    
    // NOTE: size_t[] statez was removed
    //       because of misalignment issues when b <= 1600
    union
    {
        private ktype[stateSize]   state;  // state
        private ubyte[state8Size]  state8; // state (ubyte)
    }
    static assert(state.sizeof == state8.sizeof, "State alias mismatch");

    mixin KeccakSponge!1;

    /// KECCAKx with the same parameters, hashing lanes messages at once.
    alias x(size_t lanes) = KECCAKx!(lanes, digestSize, shakeSize, width, rounds);

    version (SHA3D_Trace) // For tests anyway
    {
        uint round_counter; // @suppress(dscanner.style.undocumented_declaration)
        bool verbose; // @suppress(dscanner.style.undocumented_declaration)
    }
    
    /// Initiate or reset the state of the instance.
    void start()
    {
        this = typeof(this).init;
    }
    
    version (SHA3D_Trace)
    void enable_verbose() // @suppress(dscanner.style.undocumented_declaration)
    {
        verbose = true;
        writeln("keccak.init capacity=", capacity, " rate=", rate, " statesz=", state8Size);
    }
    
    /// Feed the algorithm with data.
    ///
    /// Also implements the $(REF isOutputRange, std,range,primitives)
    /// interface for `ubyte` and `const(ubyte)[]`.
    /// Params: input = Input data to digest
    void put(scope const(ubyte)[] input...) @trusted
    {
        checkAbsorbing();

        size_t i = pt;
        
        // Process wordwise if properly word-aligned aligned.
        // Disabled if the width is lower than 400 (ktype=short).
        static if (width >= 400)
        {
            // NOTE: Compared against ktype.sizeof, not ktype.alignof,
            //       because the word-indexed state math below requires it.
            //       On some ABIs alignof < sizeof (e.g., ulong.alignof == 4
            //       on 32-bit x86 Linux), which would pass an alignof check
            //       while state[i / ktype.sizeof] lands on the wrong lane.
            if ((i | cast(size_t)input.ptr) % ktype.sizeof == 0) // ptr width
            {
                static assert(rate % ktype.sizeof == 0);
                foreach (const word; (cast(ktype*)input.ptr)[0..input.length / ktype.sizeof])
                {
                    state[i / ktype.sizeof] ^= word;
                    i += ktype.sizeof; // word width
                    if (i >= rate)
                    {
                        transform;
                        i = 0;
                    }
                }
                input = input[input.length - (input.length % ktype.sizeof)..input.length];
            }
        }
        
        // Process remainder bytewise.
        foreach (const b; input)
        {
            state8.ptr[i++] ^= b;
            if (i >= rate)
            {
                transform;
                i = 0;
            }
        }
        
        pt = i;
    }
    
    /// Returns the finished hash.
    ///
    /// For SHA-3, this resets the state, following the std.digest
    /// convention, making the instance immediately reusable. For SHAKE,
    /// the state is kept so that further calls continue the XOF output
    /// stream; call start() to reset it.
    /// Returns: Digest.
    ubyte[digestSizeBytes] finish()
    {
        return spongeFinish();
    }

private:

    /// Byte i of the sponge state, lane is always 0.
    ref ubyte byteAt(size_t i, size_t lane) return
    {
        return state8[i];
    }

    /// Copies length state bytes starting at from into output at at.
    void extract(ref ubyte[digestSizeBytes] output, size_t at, size_t from, size_t length)
    {
        output[at..at + length] = state8[from..from + length];
    }

    void transform()
    {
        version (BigEndian) swap;
        
        version (SHA3D_Trace) if (verbose) writefln("keccak.transform=%d", ++round_counter);

        // NOTE: Locals over fields
        //
        //       The state is copied to a local array for the duration of
        //       the rounds. Fields are reached through `this`, which the
        //       optimizer must assume aliases other memory, forcing every
        //       step through memory. Locals can be kept in registers.
        ktype[stateSize] st = state;

        for (size_t round; round < rounds; ++round)
        {
            keccakRound!width(st, K_RC[round]);

            version (SHA3D_Trace)
            {
                if (verbose)
                {
                    writefln("keccak.round=%d", round + 1);
                    int i;
                    foreach (ulong s; st)
                        if (i & 1)
                            writefln(" s[%2d]=%16x", i++, s);
                        else
                            writef("\ts[%2d]=%16x", i++, s);
                    writeln;
                }
            }
        }

        state = st;

        version (BigEndian) swap;
    }

    version (BigEndian)
    void swap()
    {
        swapLanes(state);
    }
}

/// Template alias for SHA-3-224.
public alias SHA3_224 = KECCAK!(224);
/// Template alias for SHA-3-256.
public alias SHA3_256 = KECCAK!(256);
/// Template alias for SHA-3-384.
public alias SHA3_384 = KECCAK!(384);
/// Template alias for SHA-3-512.
public alias SHA3_512 = KECCAK!(512);
/// Template alias for SHAKE-128.
public alias SHAKE128 = KECCAK!(128, 128);
/// Template alias for SHAKE-256.
public alias SHAKE256 = KECCAK!(256, 256);

/// Checks block sizes from FIPS PUB 202, used for HMAC.
@safe unittest
{
    static assert(SHA3_224.blockSize / 8 == 144);
    static assert(SHA3_256.blockSize / 8 == 136);
    static assert(SHA3_384.blockSize / 8 == 104);
    static assert(SHA3_512.blockSize / 8 ==  72);
}

/// Convience alias using the SHA-3 implementation.
auto sha3_224Of(T...)(T data) { return digest!(SHA3_224, T)(data); }
/// Ditto
auto sha3_256Of(T...)(T data) { return digest!(SHA3_256, T)(data); }
/// Ditto
auto sha3_384Of(T...)(T data) { return digest!(SHA3_384, T)(data); }
/// Ditto
auto sha3_512Of(T...)(T data) { return digest!(SHA3_512, T)(data); }
/// Ditto
auto shake128Of(T...)(T data) { return digest!(SHAKE128, T)(data); }
/// Ditto
auto shake256Of(T...)(T data) { return digest!(SHAKE256, T)(data); }

/// Template API for hashing several messages at once with SIMD vectors.
///
/// Runs one Keccak state per lane in lockstep, with each vector holding the
/// same word of every state. Each put call takes one message per lane and
/// all of them must be the same length. finish returns one digest per lane,
/// each identical to what KECCAK gives for that lane's message.
///
/// Parameters after lanes match KECCAK. Check $(D isKECCAKxSupported) for
/// which lane counts the compiler and target can do.
///
/// Examples:
/// ---
/// SHA3_256.x!2 sha3_256x2; // or KECCAKx!(2, 256)
/// sha3_256x2.put(cast(const(ubyte)[])"abc", cast(const(ubyte)[])"def");
/// ubyte[32][2] digests = sha3_256x2.finish();
/// ---
///
/// Params:
///   lanes = Number of messages hashed at once.
///   digestSize = Digest size in bits.
///   shakeSize = SHAKE XOF digest size in bits, replacing digest size. Defaults to 0 for SHA-3.
///   width = Permutation size in bits. Defaults to 1600.
///   rounds = Number of rounds for transformation function. Defaults to 24.
///
/// Throws: No exceptions are thrown.
public struct KECCAKx(size_t lanes, uint digestSize,
    uint shakeSize = 0, uint width = 1600, size_t rounds = 24)
{
    @safe: @nogc: nothrow: pure:
    
    static assert(isKECCAKxSupported!(lanes, width),
        "Lane count and width not supported here, see isKECCAKxSupported.");
    
    private alias K = KECCAK!(digestSize, shakeSize, width, rounds);
    alias ktype = K.ktype; /// Lane type for this width
    alias vtype = __vector(ktype[lanes]); /// Vector of one lane per state
    
    /// Block size in bits as required for HMAC.
    enum blockSize = K.blockSize;
    
    private enum rate = K.rate; /// Sponge rate in bytes
    private enum delim = K.delim; /// Padding delimiter when finishing
    private enum digestSizeBytes = K.digestSizeBytes; /// Digest size in bytes per lane
    
    union
    {
        private vtype[25] state; // state
        private ktype[25 * lanes] words; // word w of lane l at w * lanes + l
        private ubyte[ktype.sizeof][lanes][25] state8; // [word][lane][byte]
    }
    
    mixin KeccakSponge!lanes;
    
    /// Initiate or reset the state of the instance.
    void start()
    {
        this = typeof(this).init;
    }
    
    /// Feed one message per lane, all of the same length.
    /// Params: input = Input data to digest, one per lane
    void put(scope const(ubyte)[][lanes] input...) @trusted
    {
        checkAbsorbing();
        
        // NOTE: assert(0) is kept with -release, reads below rely on it.
        size_t len = input[0].length;
        foreach (ref const(ubyte)[] e; input)
            if (e.length != len)
                assert(0, "All lanes must be given the same length.");
        
        size_t i = pt;
        size_t o;
        
        // Bytewise until word aligned.
        for (; o < len && i % ktype.sizeof; ++o)
        {
            foreach (l; 0..lanes)
                byteAt(i, l) ^= input[l].ptr[o];
            if (++i >= rate)
            {
                transform;
                i = 0;
            }
        }
        
        // Wordwise, gathering the same word of each message into a vector.
        static assert(rate % ktype.sizeof == 0);
        for (; len - o >= ktype.sizeof; o += ktype.sizeof)
        {
            vtype v = void;
            foreach (l; 0..lanes)
                (cast(ubyte*)&v.array[l])[0..ktype.sizeof] =
                    input[l].ptr[o..o + ktype.sizeof];
            state[i / ktype.sizeof] ^= v;
            i += ktype.sizeof;
            if (i >= rate)
            {
                transform;
                i = 0;
            }
        }
        
        // Remainder bytewise, never reaching the end of the rate.
        for (; o < len; ++o, ++i)
        {
            foreach (l; 0..lanes)
                byteAt(i, l) ^= input[l].ptr[o];
        }
        
        pt = i;
    }
    
    /// Returns the finished hashes, one per lane.
    ///
    /// Like KECCAK, SHA-3 resets the state and SHAKE keeps squeezing on
    /// further calls until start() is called.
    /// Returns: Digests.
    ubyte[digestSizeBytes][lanes] finish()
    {
        return spongeFinish();
    }
    
private:
    
    /// Byte i of the sponge state of lane l.
    ref ubyte byteAt(size_t i, size_t l) return
    {
        return state8[i / ktype.sizeof][l][i % ktype.sizeof];
    }
    
    /// Copies length state bytes of every lane starting at from into output at at.
    void extract(ref ubyte[digestSizeBytes][lanes] output, size_t at, size_t from, size_t length)
    {
        foreach (l; 0..lanes)
            foreach (k; 0..length)
                output[l][at + k] = byteAt(from + k, l);
    }
    
    /// Applies the permutation to every lane.
    void transform()
    {
        version (BigEndian) swapLanes(words);
        
        vtype[25] st = state; // See KECCAK.transform for why a local
        for (size_t round; round < rounds; ++round)
            keccakRound!width(st, K.K_RC[round]);
        state = st;
        
        version (BigEndian) swapLanes(words);
    }
}

/// Two lanes of 64 bits are available on every x86-64 compiler.
version (X86_64) @safe unittest
{
    static assert(isKECCAKxSupported!2);
    
    SHA3_256.x!2 h;
    h.put(cast(const(ubyte)[])"abc", cast(const(ubyte)[])"xyz");
    ubyte[32][2] r = h.finish();
    assert(r[0].toHexLower() ==
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    assert(r[1] == sha3_256Of("xyz"));
    
    // Custom definitions work the same way
    alias SHAKE256_160 = KECCAK!(256, 160);
    static assert(is(SHAKE256_160.x!2 == KECCAKx!(2, 256, 160)));
}

/// Checks every lane of KECCAKx against KECCAK, fed in uneven chunks.
version (unittest)
private void testKECCAKx(size_t lanes, uint digestSize,
    uint shakeSize = 0, uint width = 1600, size_t rounds = 24)()
{
    static if (isKECCAKxSupported!(lanes, width))
    {
        alias S = KECCAK!(digestSize, shakeSize, width, rounds);
        alias X = KECCAKx!(lanes, digestSize, shakeSize, width, rounds);
        
        ubyte[700][lanes] data;
        foreach (l; 0..lanes)
            foreach (k, ref ubyte b; data[l])
                b = cast(ubyte)(k * 7 + l * 31 + 1);
        
        enum r = S.rate;
        static immutable size_t[] lengths = [
            0, 1, 3, 7, 8, 9, 15, 17, r - 1, r, r + 1, 2 * r + 5, 700
        ];
        X x;
        foreach (size_t len; lengths)
        {
            S[lanes] ref_;
            foreach (l; 0..lanes)
                ref_[l].put(data[l][0..len]);
            
            size_t o, chunk = 1;
            while (o < len)
            {
                size_t e = o + chunk > len ? len : o + chunk;
                const(ubyte)[][lanes] part;
                foreach (l; 0..lanes)
                    part[l] = data[l][o..e];
                x.put(part);
                o = e;
                chunk = chunk * 2 + 1;
            }
            
            // SHAKE: second call checks the squeeze stream continues
            foreach (_; 0..(shakeSize ? 2 : 1))
            {
                typeof(x.finish()) got = x.finish();
                foreach (l; 0..lanes)
                    assert(got[l] == ref_[l].finish());
            }
            static if (shakeSize)
                x.start();
        }
    }
}

/// KECCAKx matches KECCAK for each lane.
@safe unittest
{
    static foreach (size_t n; [2, 4, 8])
    {
        testKECCAKx!(n, 224);
        testKECCAKx!(n, 256);
        testKECCAKx!(n, 384);
        testKECCAKx!(n, 512);
        testKECCAKx!(n, 128, 128);
        testKECCAKx!(n, 256, 256);
        testKECCAKx!(n, 256, 1000); // XOF longer than the rate
        testKECCAKx!(n, 128, 256, 1600, 12); // TurboSHAKE128
    }
    // Smaller widths, 128-bit and 256-bit vectors
    testKECCAKx!(4, 256, 0, 800, 22);
    testKECCAKx!(8, 256, 0, 800, 22);
    testKECCAKx!(8, 128, 128, 400, 20);
    testKECCAKx!(16, 128, 128, 400, 20);
    testKECCAKx!(16, 64, 0, 200, 18);
    testKECCAKx!(32, 64, 0, 200, 18);
}

// Unittests based on https://www.di-mgt.com.au/sha_testvectors.html

/// Internal alias to help compare strings
private alias toHexLower = toHexString!(LetterCase.lower);

/// Test against empty datasets
@safe unittest
{
    assert(sha3_224Of("").toHexLower() ==
        "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");

    assert(sha3_256Of("").toHexLower() ==
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");

    assert(sha3_384Of("").toHexLower() ==
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"~
        "c3713831264adb47fb6bd1e058d5f004");

    assert(sha3_512Of("").toHexLower() ==
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"~
        "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");

    assert(shake128Of("").toHexLower() ==
        "7f9c2ba4e88f827d616045507605853e");

    assert(shake256Of("").toHexLower() ==
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
}

/// Using convenience wrappers.
@safe unittest
{
    assert(sha3_224Of("abc").toHexLower() ==
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");

    assert(sha3_256Of("abc").toHexLower() ==
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");

    assert(sha3_384Of("abc").toHexLower() ==
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"~
        "98d88cea927ac7f539f1edf228376d25");

    assert(sha3_512Of("abc").toHexLower() ==
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"~
        "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");

    assert(shake128Of("abc").toHexLower() ==
        "5881092dd818bf5cf8a3ddb793fbcba7");

    assert(shake256Of("abc").toHexLower() ==
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739");
}

/// Template API functions.
@safe unittest
{
    SHA3_224 hash;
    hash.start();
    ubyte[1024] data; // 1024 cleared bytes
    hash.put(data);
    ubyte[28] result = hash.finish();
    assert(result.toHexLower() ==
        "8c6c078646496be04b6f06d0ae323e62bbd0d08201f6a1bbb475ba3e");
}

/// Template API features.
@safe unittest
{
    // NOTE: Because the digest is a structure, it must be passed by reference.
    void doSomething(T)(ref T hash)
        if (isDigest!T)
        {
            hash.put(cast(ubyte) 0);
        }
    SHA3_224 sha;
    sha.start();
    doSomething(sha);
    assert(sha.finish().toHexLower() ==
        "bdd5167212d2dc69665f5a8875ab87f23d5ce7849132f56371a19096");
}

/// finish() resets SHA-3 digests, following the std.digest convention,
/// so instances are directly reusable.
@safe unittest
{
    import std.string : representation;

    SHA3_256 hash;
    hash.start();
    hash.put("abc".representation);
    ubyte[32] first = hash.finish();
    // No start() call needed in-between.
    hash.put("abc".representation);
    assert(hash.finish() == first);
}

/// This module conforms to the Digest API.
@safe unittest
{
    assert(isDigest!SHA3_224);
    assert(isDigest!SHA3_256);
    assert(isDigest!SHA3_384);
    assert(isDigest!SHA3_512);
    assert(isDigest!SHAKE128);
    assert(isDigest!SHAKE256);
}

/// The KECCAK structure has a blockSize field.
@safe unittest
{
    assert(hasBlockSize!SHA3_224);
    assert(hasBlockSize!SHA3_256);
    assert(hasBlockSize!SHA3_384);
    assert(hasBlockSize!SHA3_512);
    assert(hasBlockSize!SHAKE128);
    assert(hasBlockSize!SHAKE256);
}

/// Using the digest template API.
@safe unittest
{
    assert(sha3_224Of("abc") == digest!SHA3_224("abc"));
    assert(sha3_256Of("abc") == digest!SHA3_256("abc"));
    assert(sha3_384Of("abc") == digest!SHA3_384("abc"));
    assert(sha3_512Of("abc") == digest!SHA3_512("abc"));
    assert(shake128Of("abc") == digest!SHAKE128("abc"));
    assert(shake256Of("abc") == digest!SHAKE256("abc"));
}

/// Using the template API.
@system unittest
{
    SHA3_224 dgst_sha3_224;
    dgst_sha3_224.put(cast(ubyte[]) "abcdef");
    dgst_sha3_224.start();
    dgst_sha3_224.put(cast(ubyte[]) "");
    assert(dgst_sha3_224.finish().toHexLower() ==
        "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");
    
    SHA3_256 dgst_sha3_256;
    dgst_sha3_256.put(cast(ubyte[]) "abcdef");
    dgst_sha3_256.start();
    dgst_sha3_256.put(cast(ubyte[]) "");
    assert(dgst_sha3_256.finish().toHexLower() ==
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    
    SHA3_384 dgst_sha3_384;
    dgst_sha3_384.put(cast(ubyte[]) "abcdef");
    dgst_sha3_384.start();
    dgst_sha3_384.put(cast(ubyte[]) "");
    assert(dgst_sha3_384.finish().toHexLower() ==
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"
        ~"c3713831264adb47fb6bd1e058d5f004");
    
    SHA3_512 dgst_sha3_512;
    dgst_sha3_512.put(cast(ubyte[]) "abcdef");
    dgst_sha3_512.start();
    dgst_sha3_512.put(cast(ubyte[]) "");
    assert(dgst_sha3_512.finish().toHexLower() ==
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"~
        "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
    
    SHAKE128 dgst_shake128;
    dgst_shake128.put(cast(ubyte[]) "abcdef");
    dgst_shake128.start();
    dgst_shake128.put(cast(ubyte[]) "");
    assert(dgst_shake128.finish().toHexLower() ==
        "7f9c2ba4e88f827d616045507605853e");
    
    SHAKE256 dgst_shake256;
    dgst_shake256.put(cast(ubyte[]) "abcdef");
    dgst_shake256.start();
    dgst_shake256.put(cast(ubyte[]) "");
    assert(dgst_shake256.finish().toHexLower() ==
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
}

/// Convenience wrappers.
@system unittest
{
    static immutable string a = "a";
    
    assert(sha3_224Of(a).toHexLower() ==
        "9e86ff69557ca95f405f081269685b38e3a819b309ee942f482b6a8b");
    assert(sha3_256Of(a).toHexLower() ==
        "80084bf2fba02475726feb2cab2d8215eab14bc6bdd8bfb2c8151257032ecd8b");
    assert(sha3_384Of(a).toHexLower() ==
        "1815f774f320491b48569efec794d249eeb59aae46d22bf77dafe25c5edc28d7"~
        "ea44f93ee1234aa88f61c91912a4ccd9");
    assert(sha3_512Of(a).toHexLower() ==
        "697f2d856172cb8309d6b8b97dac4de344b549d4dee61edfb4962d8698b7fa80"~
        "3f4f93ff24393586e28b5b957ac3d1d369420ce53332712f997bd336d09ab02a");
    assert(shake128Of(a).toHexLower() ==
        "85c8de88d28866bf0868090b3961162b");
    assert(shake256Of(a).toHexLower() ==
        "867e2cb04f5a04dcbd592501a5e8fe9ceaafca50255626ca736c138042530ba4");
        
    static immutable string abc = "abc";
    
    assert(sha3_224Of(abc).toHexLower() ==
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf");
    assert(sha3_256Of(abc).toHexLower() ==
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    assert(sha3_384Of(abc).toHexLower() ==
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2"~
        "98d88cea927ac7f539f1edf228376d25");
    assert(sha3_512Of(abc).toHexLower() ==
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"~
        "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    assert(shake128Of(abc).toHexLower() ==
        "5881092dd818bf5cf8a3ddb793fbcba7");
    assert(shake256Of(abc).toHexLower() ==
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739");
    
    immutable string longString =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    
    assert(sha3_224Of(longString).toHexLower() ==
        "8a24108b154ada21c9fd5574494479ba5c7e7ab76ef264ead0fcce33");
    assert(sha3_256Of(longString).toHexLower() ==
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376");
    assert(sha3_384Of(longString).toHexLower() ==
        "991c665755eb3a4b6bbdfb75c78a492e8c56a22c5c4d7e429bfdbc32b9d4ad5a"~
        "a04a1f076e62fea19eef51acd0657c22");
    assert(sha3_512Of(longString).toHexLower() ==
        "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636d"~
        "ee691fbe0c985302ba1b0d8dc78c086346b533b49c030d99a27daf1139d6e75e");
    assert(shake128Of(longString).toHexLower() ==
        "1a96182b50fb8c7e74e0a707788f55e9");
    assert(shake256Of(longString).toHexLower() ==
        "4d8c2dd2435a0128eefbb8c36f6f87133a7911e18d979ee1ae6be5d4fd2e3329");
    
    ubyte[] onemilliona = new ubyte[1_000_000];
    onemilliona[] = 'a';
    
    assert(sha3_224Of(onemilliona).toHexLower() ==
        "d69335b93325192e516a912e6d19a15cb51c6ed5c15243e7a7fd653c");
    assert(sha3_256Of(onemilliona).toHexLower() ==
        "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1");
    assert(sha3_384Of(onemilliona).toHexLower() ==
        "eee9e24d78c1855337983451df97c8ad9eedf256c6334f8e948d252d5e0e7684"~
        "7aa0774ddb90a842190d2c558b4b8340");
    assert(sha3_512Of(onemilliona).toHexLower() ==
        "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859"~
        "ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87");
    assert(shake128Of(onemilliona).toHexLower() ==
        "9d222c79c4ff9d092cf6ca86143aa411");
    assert(shake256Of(onemilliona).toHexLower() ==
        "3578a7a4ca9137569cdf76ed617d31bb994fca9c1bbf8b184013de8234dfd13a");
}

// Because WrapperDigest requires functions to be nothrow
version (SHA3D_Trace) {} else
{
    /// OOP API SHA-3/SHAKE implementation alias.
    public alias SHA3_224Digest = WrapperDigest!SHA3_224;
    /// Ditto
    public alias SHA3_256Digest = WrapperDigest!SHA3_256;
    /// Ditto
    public alias SHA3_384Digest = WrapperDigest!SHA3_384;
    /// Ditto
    public alias SHA3_512Digest = WrapperDigest!SHA3_512;
    /// Ditto
    public alias SHAKE128Digest = WrapperDigest!SHAKE128;
    /// Ditto
    public alias SHAKE256Digest = WrapperDigest!SHAKE256;
    
    /// Using the OOP API.
    @system unittest
    {
        assert(new SHA3_224Digest().finish().toHexLower() ==
            "6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7");
        
        assert(new SHA3_256Digest().finish().toHexLower() ==
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
        
        assert(new SHA3_384Digest().finish().toHexLower() ==
            "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a"~
            "c3713831264adb47fb6bd1e058d5f004");
        
        assert(new SHA3_512Digest().finish().toHexLower() ==
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"~
            "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26");
        
        assert(new SHAKE128Digest().finish().toHexLower() ==
            "7f9c2ba4e88f827d616045507605853e");
        
        assert(new SHAKE256Digest().finish().toHexLower() ==
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    }
    
    /// Testing out various SHAKE XOFs.
    @system unittest
    {
        import std.conv : hexString;
        
        // Define SHAKE-128/256
        alias SHAKE128_256 = KECCAK!(128, 256);
        alias SHAKE128_256Digest = WrapperDigest!SHAKE128_256;
        auto shake128_256Of(T...)(T data) { return digest!(SHAKE128_256, T)(data); }
        
        // SHAKE128("", 256) =
        const auto shake128_256empty = hexString!(
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        
        // Using convenience alias
        assert(shake128_256Of("") == shake128_256empty);
        
        // Using OOP API
        Digest shake128_256 = new SHAKE128_256Digest();
        assert(shake128_256.finish() == shake128_256empty);
        
        // Define SHAKE-256/512
        alias SHAKE256_512 = KECCAK!(256, 512);
        alias SHAKE256_512Digest = WrapperDigest!SHAKE256_512;
        auto shake256_512Of(T...)(T data) { return digest!(SHAKE256_512, T)(data); }
        
        // SHAKE256("", 512) =
        const auto shake256_512empty = hexString!(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"~
            "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be");
        
        // Convenience alias
        assert(shake256_512Of("") == shake256_512empty);
        
        // OOP API
        Digest shake256_512 = new SHAKE256_512Digest();
        assert(shake256_512.finish() == shake256_512empty);
    }
}

/// Making digests using XOFs.
@system unittest
{
    // Define SHAKE-256/2048
    alias SHAKE256_2048 = KECCAK!(256, 2048);
    auto shake256_2048Of(T...)(T data) { return digest!(SHAKE256_2048, T)(data); }
    
    // SHAKE-256/2048('abc')
    assert(shake256_2048Of("abc").toHexLower() ==
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"~
        "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"~
        "1385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78"~
        "dbcddbd912993f0913f164fb2ce95131a2d09a3e6d51cbfc622720d7a75c6334"~
        "e8a2d7ec71a7cc29cf0ea610eeff1a588290a53000faa79932becec0bd3cd0b3"~
        "3a7e5d397fed1ada9442b99903f4dcfd8559ed3950faf40fe6f3b5d710ed3b67"~
        "7513771af6bfe11934817e8762d9896ba579d88d84ba7aa3cdc7055f6796f195"~
        "bd9ae788f2f5bb96100d6bbaff7fbc6eea24d4449a2477d172a5507dcc931412");
    
    // Define SHAKE-256/160
    // Test: KeccakSum --shake256 --outputbits 160 --hex empty_file
    alias SHAKE256_160 = KECCAK!(256, 160);
    auto shake256_160Of(T...)(T data) { return digest!(SHAKE256_160, T)(data); }
    
    assert(shake256_160Of("").toHexLower() == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea");
    
    // Define SHAKE-128/16 (minimum for SHA3VS)
    alias SHAKE128_16 = KECCAK!(128, 16);
    auto shake128_16f(T...)(T data) { return digest!(SHAKE128_16, T)(data); }
    
    assert(shake128_16f("abc").toHexLower() == "5881");
}

/// TurboSHAKE via reduced-round instantiations, using the default
/// domain separation byte (D=0x1f). Test vectors from RFC 9861.
@system unittest
{
    import std.conv : hexString;

    // TurboSHAKE128: Keccak-p[1600,12] with a rate of 168 Bytes.
    alias TurboSHAKE128 = KECCAK!(128, 256, 1600, 12);
    auto turboshake128Of(T...)(T data) { return digest!(TurboSHAKE128, T)(data); }

    // TurboSHAKE128(M=``, D=`1F`, 32)
    assert(turboshake128Of("") == hexString!(
        "1e415f1c5983aff2169217277d17bb538cd945a397ddec541f1ce41af2c1b74c"));

    // TurboSHAKE256: Keccak-p[1600,12] with a rate of 136 Bytes.
    alias TurboSHAKE256 = KECCAK!(256, 512, 1600, 12);
    auto turboshake256Of(T...)(T data) { return digest!(TurboSHAKE256, T)(data); }

    // TurboSHAKE256(M=``, D=`1F`, 64)
    assert(turboshake256Of("") == hexString!(
        "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db"~
        "11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0"));

    // ptn(n) repeats the pattern `00 01 02 .. FA` truncated to n bytes.
    ubyte[] ptn = new ubyte[17 * 17];
    foreach (i, ref b; ptn)
        b = cast(ubyte)(i % 251);

    // TurboSHAKE128(M=ptn(17**2), D=`1F`, 32)
    assert(turboshake128Of(ptn) == hexString!(
        "96c77c279e0126f7fc07c9b07f5cdae1e0be60bdbe10620040e75d7223a624d2"));
}

/// Testing with HMAC
@system unittest
{
    // NOTE: OpenSSL (3.0.1) seems to be incapable of producing a hash
    //       using SHAKE and HMAC. However, this should work since
    //       unittests for SHA3+HMAC hashes are already passing.
    
    import std.ascii : LetterCase;
    import std.string : representation;
    import std.digest.hmac : hmac;
    
    string input = "The quick brown fox jumps over the lazy dog";
    auto secret = "secret".representation;
    
    assert(input
        .representation
        .hmac!SHA3_256(secret)
        .toHexLower() ==
        "93379fab68fae6d0fde0c816ea8a49fbd3c80f136c6af08bc61df5268d01b4d8");
    assert(input
        .representation
        .hmac!SHA3_512(secret)
        .toHexLower() ==
        "394e52da72b28bab49174a0d22cd48eac415de750027e6485ceb945b9948d8ae"~
        "e656e61e217ac1352a41c66454e2a9ae830fddbdf4f8aa6215c586b88e158ee8");
}

/// Ensure the word-aligned fast path in put() agrees with byte-wise feeding.
/// Exercises ktype = ulong (1600), uint (800), ushort (400), ubyte (200).
@safe unittest
{
    void check(Digest)()
    {
        // GC allocation guarantees alignment for any ktype.
        auto data = new ubyte[200];
        foreach (i, ref b; data) b = cast(ubyte)((i * 31 + 7) & 0xff);

        Digest fast;
        fast.start();
        fast.put(data);
        auto fastOut = fast.finish();

        Digest slow;
        slow.start();
        foreach (b; data)
            slow.put(b);
        auto slowOut = slow.finish();

        assert(fastOut == slowOut);

        // Start the sponge at a non-word-aligned offset to exercise the
        // fast path alignment check (regression for ABIs where
        // ktype.alignof < ktype.sizeof, like ulong on 32-bit x86 Linux).
        Digest offset;
        offset.start();
        offset.put(data[0..4]);
        offset.put(data[4..$]);
        assert(offset.finish() == slowOut);
    }

    check!SHA3_256();
    check!SHA3_512();
    check!(KECCAK!(128, 256, 800, 22))();
    check!(KECCAK!(128, 256, 400, 20))();
    check!(KECCAK!(64, 0, 200, 18))();
}

/// Keccak-p[400, 20] permutation of an all-zero state.
/// Reference: XKCP KeccakF-400-IntermediateValues.txt
@safe unittest
{
    KECCAK!(128, 256, 400, 20) k;
    k.transform();
    static immutable ubyte[50] expected = [
        0xF5, 0x09, 0xAC, 0x40, 0xA9, 0x0F, 0xF5, 0x14, 0x9F, 0xE8,
        0xA0, 0xEC, 0xD1, 0x5B, 0x70, 0x78, 0xF0, 0xEF, 0x8F, 0xBF,
        0x37, 0x03, 0x52, 0x60, 0x75, 0xDC, 0xC9, 0x0E, 0x76, 0xE7,
        0x46, 0x52, 0xA1, 0x59, 0x81, 0x5D, 0x95, 0x6D, 0x14, 0x6E,
        0x3E, 0x63, 0xEE, 0x58, 0xFF, 0x71, 0x4C, 0x71, 0x8E, 0xB3,
    ];
    assert(k.state8 == expected);
}

/// Keccak-p[200, 18] permutation of an all-zero state.
/// Reference: XKCP KeccakF-200-IntermediateValues.txt
@safe unittest
{
    KECCAK!(64, 0, 200, 18) k;
    k.transform();
    static immutable ubyte[25] expected = [
        0x3C, 0x28, 0x26, 0x84, 0x1C, 0xB3, 0x5C, 0x17, 0x1E, 0xAA,
        0xE9, 0xB8, 0x11, 0x13, 0x4C, 0xEA, 0xA3, 0x85, 0x2C, 0x69,
        0xD2, 0xC5, 0xAB, 0xAF, 0xEA,
    ];
    assert(k.state8 == expected);
}

/// Keccak-p[800, 22] permutation of an all-zero state.
/// Reference: XKCP KeccakF-800-IntermediateValues.txt
@safe unittest
{
    KECCAK!(128, 256, 800, 22) k;
    k.transform();
    static immutable ubyte[100] expected = [
        0x5D, 0xD4, 0x31, 0xE5, 0xFB, 0xC6, 0x04, 0xF4, 0x99, 0xBF,
        0xA0, 0x23, 0x2F, 0x45, 0xF8, 0xF1, 0x42, 0xD0, 0xFF, 0x51,
        0x78, 0xF5, 0x39, 0xE5, 0xA7, 0x80, 0x0B, 0xF0, 0x64, 0x36,
        0x97, 0xAF, 0x4C, 0xF3, 0x5A, 0xBF, 0x24, 0x24, 0x7A, 0x22,
        0x15, 0x27, 0x17, 0x88, 0x84, 0x58, 0x68, 0x9F, 0x54, 0xD0,
        0x5C, 0xB1, 0x0E, 0xFC, 0xF4, 0x1B, 0x91, 0xFA, 0x66, 0x61,
        0x9A, 0x59, 0x9E, 0x1A, 0x1F, 0x0A, 0x97, 0xA3, 0x87, 0x96,
        0x65, 0xAB, 0x68, 0x8D, 0xAB, 0xAF, 0x15, 0x10, 0x4B, 0xE7,
        0x98, 0x1A, 0x00, 0x34, 0xF3, 0xEF, 0x19, 0x41, 0x76, 0x0E,
        0x0A, 0x93, 0x70, 0x80, 0xB2, 0x87, 0x96, 0xE9, 0xEF, 0x11,
    ];
    assert(k.state8 == expected);
}

version (TestOverflow)
{
    /// Testing against buffer overflow.
    /// Enabled via "dub test -c test-overflow"
    // https://mouha.be/sha-3-buffer-overflow/
    @system unittest
    {
        import std.conv : hexString;
        import core.memory : GC;
        
        ubyte[] buf = new ubyte[uint.max];
        
        // Test for overflow
        SHA3_224 sha3_224;
        sha3_224.put(0);
        sha3_224.put(buf);
        
        GC.free(buf.ptr);
        
        assert(sha3_224.finish().toHexLower() ==
            "c5bcc3bc73b5ef45e91d2d7c70b64f196fac08eee4e4acf6e6571ebe");
        
        ubyte[] buf2 = new ubyte[uint.max];
        
        // Test for infinite loop
        sha3_224.start();
        sha3_224.put(0);
        sha3_224.put(buf2);
        
        GC.free(buf2.ptr);
    }
}

/// Testing smaller widths.
/+@system unittest
{
    import std.conv : hexString;
    import std.stdio : writefln;
    
    // Keccak-p[800,22]
    // https://github.com/XKCP/XKCP/blob/master/tests/TestVectors/KeccakF-800-IntermediateValues.txt
    // The file only goes through 2 sets of arounds, which matches,
    // test vectors, but this requires at least 4 sets of rounds to finish
    // since the rate is 36 Bytes (3 rounds + 1 finishing).
    
    // Defines primitive Keccak-p[800,22]
    // Digest size of 256 bits, using SHA-3 delimiter
    alias KECCAK800 = KECCAK!(256, 0, 800, 22);
    auto k800Of(T...)(T data) { return digest!(KECCAK800, T)(data); }
    
    ubyte[] input = new ubyte[100];
    input[] = 0;
    
    /*
    5D D4 31 E5 FB C6 04 F4 99 BF A0 23 2F 45 F8 F1
    42 D0 FF 51 78 F5 39 E5 A7 80 0B F0 64 36 97 AF
    4C F3 5A BF 24 24 7A 22 15 27 17 88 84 58 68 9F
    54 D0 5C B1 0E FC F4 1B 91 FA 66 61 9A 59 9E 1A
    1F 0A 97 A3 87 96 65 AB 68 8D AB AF 15 10 4B E7
    98 1A 00 34 F3 EF 19 41 76 0E 0A 93 70 80 B2 87
    96 E9 EF 11
    */
    KECCAK800 k800;
    version (SHA3D_Trace) k800.enable_verbose();
    k800.put(input);
    ubyte[32] r = k800.finish();
    assert(r == hexString!(
    //assert(k800Of(input) == hexString!(
        "5dd431e5fbc604f499bfa0232f45f8f142d0ff5178f539e5a7800bf0643697af"));
}+/

/// Using XOF as a PRNG: repeated finish() must continue the squeeze stream.
@system unittest
{
    import std.conv : hexString;

    // Define SHAKE-256/1024
    alias SHAKE256_1024 = KECCAK!(256, 1024);

    SHAKE256_1024 digest;
    digest.put(cast(ubyte[])"abc"); // Seed ish

    assert(digest.finish() == hexString!(
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"~
        "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"~
        "1385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78"~
        "dbcddbd912993f0913f164fb2ce95131a2d09a3e6d51cbfc622720d7a75c6334"));
    assert(digest.finish() == hexString!(
        "e8a2d7ec71a7cc29cf0ea610eeff1a588290a53000faa79932becec0bd3cd0b3"~
        "3a7e5d397fed1ada9442b99903f4dcfd8559ed3950faf40fe6f3b5d710ed3b67"~
        "7513771af6bfe11934817e8762d9896ba579d88d84ba7aa3cdc7055f6796f195"~
        "bd9ae788f2f5bb96100d6bbaff7fbc6eea24d4449a2477d172a5507dcc931412"));
}
