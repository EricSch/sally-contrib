// SPDX-License-Identifier: GPL-2.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "crypto.h"
#include "unicodepath.h"
#include <bcrypt.h>
#include <sddl.h>
#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>
#include <cstring>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

namespace salcrypt
{
    namespace
    {
        constexpr DWORD Chunk = 1024 * 1024;
        constexpr unsigned long long Limit = 1ull << 40; // v1 maximum: one TiB per file
        void Require(bool ok, const char* reason)
        {
            if (!ok)
                throw std::runtime_error(reason);
        }
        void Tick(const Progress& p, unsigned long long done, unsigned long long total)
        {
            if (p && !p(done, total))
                throw std::runtime_error("Operation cancelled.");
        }
        struct File
        {
            HANDLE h = INVALID_HANDLE_VALUE;
            explicit File(HANDLE value) : h(value) { Require(h != INVALID_HANDLE_VALUE, "Cannot open file (check permissions and existing output names)."); }
            ~File() { CloseHandle(h); }
            File(const File&) = delete;
            File& operator=(const File&) = delete;
        };
        std::wstring Path(const std::wstring& s)
        {
            std::wstring p;
            Require(salamander::unicode::ExtendedPath(s, p), "Invalid file path.");
            return p;
        }
        void Regular(HANDLE h)
        {
            BY_HANDLE_FILE_INFORMATION i{};
            Require(GetFileInformationByHandle(h, &i) != FALSE && !(i.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)),
                    "Select regular files; directories and links are not supported in this operation.");
            Require(GetFileType(h) == FILE_TYPE_DISK, "Only disk files are supported.");
        }
        void Read(HANDLE h, void* buffer, DWORD size)
        {
            auto p = static_cast<unsigned char*>(buffer);
            while (size)
            {
                DWORD n = 0;
                Require(ReadFile(h, p, size, &n, nullptr) && n, "Truncated or unreadable file.");
                size -= n;
                p += n;
            }
        }
        void Write(HANDLE h, const void* buffer, DWORD size)
        {
            auto p = static_cast<const unsigned char*>(buffer);
            while (size)
            {
                DWORD n = 0;
                Require(WriteFile(h, p, size, &n, nullptr) && n, "Cannot write output (disk full or permissions).");
                size -= n;
                p += n;
            }
        }
        void Eof(HANDLE h)
        {
            unsigned char c;
            DWORD n;
            Require(ReadFile(h, &c, 1, &n, nullptr) && n == 0, "Unexpected trailing data or input changed.");
        }
        void Put(unsigned char* p, unsigned long long n, unsigned count)
        {
            for (unsigned i = 0; i < count; ++i)
            {
                p[i] = static_cast<unsigned char>(n);
                n >>= 8;
            }
        }
        unsigned long long Get(const unsigned char* p, unsigned count)
        {
            unsigned long long n = 0;
            for (unsigned i = 0; i < count; ++i)
                n |= static_cast<unsigned long long>(p[i]) << (8 * i);
            return n;
        }
        void Random(void* p, ULONG n)
        {
            Require(BCryptGenRandom(nullptr, static_cast<PUCHAR>(p), n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0, "System random generator failed.");
        }
        struct Temp
        {
            std::unique_ptr<File> file;
            bool committed = false;
            explicit Temp(const std::wstring& destination)
            {
                const auto pos = destination.find_last_of(L'\\');
                Require(pos != std::wstring::npos, "Output needs an absolute directory.");
                unsigned char random[16];
                Random(random, sizeof random);
                std::wstring name = destination.substr(0, pos + 1) + L".salcrypt-";
                for (auto b : random)
                {
                    name += L"0123456789abcdef"[b >> 4];
                    name += L"0123456789abcdef"[b & 15];
                }
                name += L".tmp";
                // Private temporary and final outputs: owner and SYSTEM, no inherited ACL.
                PSECURITY_DESCRIPTOR sd = nullptr;
                Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr) != FALSE,
                        "Cannot create private output permissions.");
                SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
                HANDLE h = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
                LocalFree(sd);
                file.reset(new File(h));
            }
            ~Temp()
            {
                if (!committed && file)
                {
                    FILE_DISPOSITION_INFO info{TRUE};
                    SetFileInformationByHandle(file->h, FileDispositionInfo, &info, sizeof info);
                }
            }
            void Commit(const std::wstring& destination)
            {
                Require(FlushFileBuffers(file->h) != FALSE, "Cannot flush output to disk.");
                std::vector<unsigned char> buffer(sizeof(FILE_RENAME_INFO) + destination.size() * sizeof(wchar_t));
                auto info = reinterpret_cast<FILE_RENAME_INFO*>(buffer.data());
                info->ReplaceIfExists = FALSE;
                info->RootDirectory = nullptr;
                info->FileNameLength = static_cast<DWORD>(destination.size() * sizeof(wchar_t));
                memcpy(info->FileName, destination.data(), info->FileNameLength);
                Require(SetFileInformationByHandle(file->h, FileRenameInfo, info, static_cast<DWORD>(buffer.size())) != FALSE,
                        "Cannot publish output: destination exists or rename failed. Originals were preserved.");
                committed = true;
            }
        };

        struct EVP_CIPHER_CTX_st;
        struct EVP_CIPHER_st;
        using Ctx = EVP_CIPHER_CTX_st;
        using Cipher = EVP_CIPHER_st;
        struct Crypto
        {
            HMODULE dll = nullptr;
            Ctx* (*ctxNew)() = nullptr;
            void (*ctxFree)(Ctx*) = nullptr;
            Cipher* (*fetch)(void*, const char*, const char*) = nullptr;
            void (*cipherFree)(Cipher*) = nullptr;
            int (*init)(Ctx*, const Cipher*, void*, const unsigned char*, const unsigned char*, int) = nullptr;
            int (*update)(Ctx*, unsigned char*, int*, const unsigned char*, int) = nullptr;
            int (*final)(Ctx*, unsigned char*, int*) = nullptr;
            int (*ctrl)(Ctx*, int, int, void*) = nullptr;
            int (*scrypt)(const char*, size_t, const unsigned char*, size_t, unsigned long long, unsigned long long, unsigned long long, unsigned long long, unsigned char*, size_t) = nullptr;
            void (*threadStop)() = nullptr;
            explicit Crypto(const std::wstring& path)
            {
                dll = LoadLibraryExW(Path(path).c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
                Require(dll != nullptr, "OpenSSL 3 runtime is missing. Install the matching OpenSSL 3 libcrypto runtime in Sally's utils directory.");
                try
                {
#define BIND(member, symbol) \
    member = reinterpret_cast<decltype(member)>(GetProcAddress(dll, symbol)); \
    Require(member != nullptr, "Incompatible OpenSSL runtime.")
                    BIND(ctxNew, "EVP_CIPHER_CTX_new");
                    BIND(ctxFree, "EVP_CIPHER_CTX_free");
                    BIND(fetch, "EVP_CIPHER_fetch");
                    BIND(cipherFree, "EVP_CIPHER_free");
                    BIND(init, "EVP_CipherInit_ex");
                    BIND(update, "EVP_CipherUpdate");
                    BIND(final, "EVP_CipherFinal_ex");
                    BIND(ctrl, "EVP_CIPHER_CTX_ctrl");
                    BIND(scrypt, "EVP_PBE_scrypt");
                    BIND(threadStop, "OPENSSL_thread_stop");
#undef BIND
                }
                catch (...)
                {
                    FreeLibrary(dll);
                    dll = nullptr;
                    throw;
                }
            }
            ~Crypto()
            {
                if (dll)
                {
                    if (threadStop)
                        threadStop();
                    FreeLibrary(dll);
                }
            }
        };
        struct Key
        {
            unsigned char data[32]{};
            ~Key() { SecureZeroMemory(data, sizeof data); }
        };
        struct Buffer : std::vector<unsigned char>
        {
            using std::vector<unsigned char>::vector;
            ~Buffer()
            {
                if (!empty())
                    SecureZeroMemory(data(), size());
            }
        };
        struct Digest
        {
            BCRYPT_ALG_HANDLE alg = nullptr;
            BCRYPT_HASH_HANDLE hash = nullptr;
            Digest()
            {
                Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0, "Cannot initialize SHA-256.");
                if (BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) < 0)
                {
                    BCryptCloseAlgorithmProvider(alg, 0);
                    alg = nullptr;
                    throw std::runtime_error("Cannot create SHA-256 state.");
                }
            }
            ~Digest()
            {
                if (hash)
                    BCryptDestroyHash(hash);
                if (alg)
                    BCryptCloseAlgorithmProvider(alg, 0);
            }
            void Add(const unsigned char* p, ULONG n) { Require(BCryptHashData(hash, const_cast<PUCHAR>(p), n, 0) >= 0, "SHA-256 failed."); }
            void Finish(unsigned char* p) { Require(BCryptFinishHash(hash, p, 32, 0) >= 0, "SHA-256 failed."); }
        };

        void Run(const std::wstring& dll, const std::wstring& source, const std::wstring& destination,
                 const Secret& password, Method method, bool decrypt, bool verify, const Progress& progress, const unsigned char* expectedHash = nullptr)
        {
            Require(!password.bytes.empty(), "A password is required.");
            Crypto api(dll);
            File input(CreateFileW(Path(source).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
            Regular(input.h);
            LARGE_INTEGER length{};
            Require(GetFileSizeEx(input.h, &length) != FALSE, "Cannot read input size.");
            std::array<unsigned char, 64> header{};
            unsigned long long size = static_cast<unsigned long long>(length.QuadPart);
            if (decrypt)
            {
                Read(input.h, header.data(), static_cast<DWORD>(header.size()));
                Require(memcmp(header.data(), "SALENC\r\n", 8) == 0 && header[8] == 1 && (header[9] == 1 || header[9] == 2) && header[10] == 1,
                        "Unsupported encrypted file format.");
                for (int i = 11; i < 16; ++i)
                    Require(header[i] == 0, "Invalid encrypted header.");
                for (int i = 44; i < 64; ++i)
                    Require(header[i] == 0, "Invalid encrypted header.");
                method = static_cast<Method>(header[9]);
                size = Get(header.data() + 36, 8);
                Require(size <= Limit && static_cast<unsigned long long>(length.QuadPart) == 64 + size + 20 * ((size + Chunk - 1) / Chunk + 1),
                        "Truncated, oversized or damaged encrypted file.");
            }
            else
            {
                Require(size <= Limit && (method == Method::AesGcm || method == Method::ChaCha), "Unsupported method or file exceeds the one TiB format limit.");
                memcpy(header.data(), "SALENC\r\n", 8);
                header[8] = 1;
                header[9] = static_cast<unsigned char>(method);
                header[10] = 1;
                Random(header.data() + 16, 20);
                Put(header.data() + 36, size, 8);
            }
            Tick(progress, 0, size);
            Key key;
            // Fixed, bounded scrypt v1 profile: 128 MiB memory, N=131072, r=8, p=1.
            Require(api.scrypt(password.bytes.data(), password.bytes.size(), header.data() + 16, 16, 131072, 8, 1, 160ull * 1024 * 1024, key.data, sizeof key.data) == 1,
                    "Password derivation failed (requires about 128 MiB memory).");
            Tick(progress, 0, size);
            std::unique_ptr<Cipher, decltype(api.cipherFree)> cipher(api.fetch(nullptr, method == Method::AesGcm ? "AES-256-GCM" : "CHACHA20-POLY1305", nullptr), api.cipherFree);
            Require(cipher != nullptr, "Encryption algorithm is unavailable.");
            std::unique_ptr<Ctx, decltype(api.ctxFree)> ctx(api.ctxNew(), api.ctxFree);
            Require(ctx != nullptr, "Cannot allocate cipher context.");
            const auto outputPath = verify ? std::wstring() : Path(destination);
            std::unique_ptr<Temp> output;
            if (!verify)
                output.reset(new Temp(outputPath));
            if (!decrypt)
                Write(output->file->h, header.data(), static_cast<DWORD>(header.size()));
            Buffer plain(Chunk + 16), encrypted(Chunk + 16);
            Digest digest;
            unsigned long long done = 0, index = 0;
            for (;; ++index)
            {
                Tick(progress, done, size);
                DWORD amount = static_cast<DWORD>(std::min<unsigned long long>(Chunk, size - done));
                unsigned char encoded[4];
                Put(encoded, amount, 4);
                unsigned char nonce[12];
                memcpy(nonce, header.data() + 32, 4);
                Put(nonce + 4, index, 8);
                unsigned char aad[76];
                memcpy(aad, header.data(), 64);
                Put(aad + 64, index, 8);
                memcpy(aad + 72, encoded, 4);
                unsigned char tag[16];
                if (decrypt)
                {
                    unsigned char actual[4];
                    Read(input.h, actual, 4);
                    Require(memcmp(actual, encoded, 4) == 0, "Invalid encrypted record length.");
                    Read(input.h, encrypted.data(), amount);
                    Read(input.h, tag, 16);
                }
                else
                    Read(input.h, plain.data(), amount);
                Require(api.init(ctx.get(), cipher.get(), nullptr, key.data, nonce, decrypt ? 0 : 1) == 1, "Cipher initialization failed.");
                int n = 0, last = 0;
                Require(api.update(ctx.get(), nullptr, &n, aad, sizeof aad) == 1, "Cannot authenticate header.");
                Require(api.update(ctx.get(), decrypt ? plain.data() : encrypted.data(), &n, decrypt ? encrypted.data() : plain.data(), amount) == 1 && n == static_cast<int>(amount), "Cipher operation failed.");
                if (decrypt)
                    Require(api.ctrl(ctx.get(), 0x11, 16, tag) == 1, "Cannot set authentication tag.");
                Require(api.final(ctx.get(), (decrypt ? plain.data() : encrypted.data()) + n, &last) == 1 && last == 0,
                        "Wrong password or damaged encrypted file. No decrypted output was published.");
                if (!decrypt)
                {
                    Require(api.ctrl(ctx.get(), 0x10, 16, tag) == 1, "Cannot obtain authentication tag.");
                    Write(output->file->h, encoded, 4);
                    Write(output->file->h, encrypted.data(), amount);
                    Write(output->file->h, tag, 16);
                }
                else if (!verify)
                    Write(output->file->h, plain.data(), amount);
                if (decrypt)
                    digest.Add(plain.data(), amount);
                if (amount == 0)
                    break; // Always authenticate a terminal record, including empty files.
                done += amount;
            }
            Eof(input.h);
            Tick(progress, size, size);
            if (expectedHash)
            {
                unsigned char actual[32];
                digest.Finish(actual);
                Require(memcmp(actual, expectedHash, 32) == 0, "Encrypted output does not match the original. Originals were preserved.");
            }
            if (output)
                output->Commit(outputPath);
        }
        Fingerprint Hash(HANDLE h, const Progress& progress)
        {
            Regular(h);
            Fingerprint f;
            Require(GetFileInformationByHandle(h, &f.info) != FALSE, "Cannot identify original.");
            BCRYPT_ALG_HANDLE alg = nullptr;
            Require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0, "Cannot initialize SHA-256.");
            struct AlgGuard
            {
                BCRYPT_ALG_HANDLE h;
                ~AlgGuard() { BCryptCloseAlgorithmProvider(h, 0); }
            } ag{alg};
            BCRYPT_HASH_HANDLE hash = nullptr;
            Require(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0, "Cannot create SHA-256 state.");
            struct HashGuard
            {
                BCRYPT_HASH_HANDLE h;
                ~HashGuard() { BCryptDestroyHash(h); }
            } hg{hash};
            Buffer buffer(Chunk);
            unsigned long long done = 0, total = (static_cast<unsigned long long>(f.info.nFileSizeHigh) << 32) | f.info.nFileSizeLow;
            for (;;)
            {
                Tick(progress, done, total);
                DWORD n = 0;
                Require(ReadFile(h, buffer.data(), Chunk, &n, nullptr) != FALSE, "Cannot read original for verification.");
                if (!n)
                    break;
                Require(BCryptHashData(hash, buffer.data(), n, 0) >= 0, "SHA-256 failed.");
                done += n;
            }
            Require(BCryptFinishHash(hash, f.hash, sizeof f.hash, 0) >= 0, "SHA-256 failed.");
            return f;
        }
    } // namespace
    void Transform(const std::wstring& dll, const std::wstring& src, const std::wstring& dst, const Secret& pw, Method m, bool decrypt, const Progress& p)
    {
        Run(dll, src, dst, pw, m, decrypt, false, p);
    }
    void Verify(const std::wstring& dll, const std::wstring& src, const Secret& pw, const Progress& p, const unsigned char* expectedHash)
    {
        Run(dll, src, L"", pw, Method::AesGcm, true, true, p, expectedHash);
    }
    Fingerprint Identify(const std::wstring& path, const Progress& p)
    {
        File file(CreateFileW(Path(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        return Hash(file.h, p);
    }
    static void RejectAlternateStreams(const std::wstring& path)
    {
        // Only the unnamed data stream is encrypted. Never silently discard ADS
        // (including Zone.Identifier) when the delete-originals option is used.
        WIN32_FIND_STREAM_DATA stream{};
        HANDLE search = FindFirstStreamW(Path(path).c_str(), FindStreamInfoStandard, &stream, 0);
        if (search != INVALID_HANDLE_VALUE)
        {
            bool extra = false;
            do
            {
                if (wcscmp(stream.cStreamName, L"::$DATA"))
                    extra = true;
            } while (FindNextStreamW(search, &stream));
            DWORD error = GetLastError();
            FindClose(search);
            Require(!extra && error == ERROR_HANDLE_EOF, "Original has additional data streams or stream enumeration failed. It was preserved.");
        }
        else
            Require(GetLastError() == ERROR_INVALID_FUNCTION || GetLastError() == ERROR_NOT_SUPPORTED || GetLastError() == ERROR_HANDLE_EOF,
                    "Cannot check original data streams. It was preserved.");
    }
    void DeleteVerifiedOriginal(const std::wstring& path, const Fingerprint& original, const Progress& p)
    {
        File file(CreateFileW(Path(path).c_str(), GENERIC_READ | DELETE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        RejectAlternateStreams(path);
        const auto now = Hash(file.h, p);
        Require(now.info.dwVolumeSerialNumber == original.info.dwVolumeSerialNumber && now.info.nFileIndexHigh == original.info.nFileIndexHigh && now.info.nFileIndexLow == original.info.nFileIndexLow &&
                    memcmp(now.hash, original.hash, 32) == 0 && now.info.nNumberOfLinks == 1,
                "Original changed or has hard links. It was preserved.");
        Tick(p, 1, 1);
        FILE_DISPOSITION_INFO info{TRUE};
        Require(SetFileInformationByHandle(file.h, FileDispositionInfo, &info, sizeof info) != FALSE, "Encrypted output is verified, but the original could not be deleted.");
    }
    void DeleteVerifiedDirectory(const std::wstring& path, const Fingerprint& original)
    {
        File file(CreateFileW(Path(path).c_str(), FILE_READ_ATTRIBUTES | DELETE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        BY_HANDLE_FILE_INFORMATION now{};
        Require(GetFileInformationByHandle(file.h, &now) && (now.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(now.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                    now.dwVolumeSerialNumber == original.info.dwVolumeSerialNumber && now.nFileIndexHigh == original.info.nFileIndexHigh && now.nFileIndexLow == original.info.nFileIndexLow,
                "Original directory changed. It was preserved.");
        RejectAlternateStreams(path);
        FILE_DISPOSITION_INFO info{TRUE};
        Require(SetFileInformationByHandle(file.h, FileDispositionInfo, &info, sizeof info) != FALSE, "Original directory is not empty or could not be deleted. Remaining contents were preserved.");
    }
    std::wstring Quote(const std::wstring& s)
    {
        std::wstring result = L"\"";
        size_t slashes = 0;
        for (auto c : s)
        {
            if (c == L'\\')
            {
                ++slashes;
                continue;
            }
            if (c == L'\"')
                result.append(slashes * 2 + 1, L'\\');
            else
                result.append(slashes, L'\\');
            slashes = 0;
            result += c;
        }
        result.append(slashes * 2, L'\\');
        result += L'\"';
        return result;
    }
} // namespace salcrypt
