// SPDX-License-Identifier: GPL-2.0-or-later
// Headless test adapter. The password is a public test fixture, never a real secret.
#include "../../src/plugins/encrypt/crypto.h"
#include "../../src/plugins/encrypt/archive.h"
#include <cstdio>
#include <cstring>
#include <stdexcept>

int wmain(int argc, wchar_t** argv)
{
    try
    {
        if (argc < 5)
            return 2;
        const std::wstring command = argv[1], engine = argv[2], input = argv[3], output = argv[4];
        salcrypt::Secret pw;
        const bool zip = command == L"zip" || (input.size() >= 4 && input.substr(input.size() - 4) == L".zip");
        const char* fixture = zip ? "correct horse battery staple ZIP" : u8"correct horse battery staple 密碼🔐";
        pw.bytes.assign(fixture, fixture + strlen(fixture));
        if (command.find(L"wrong") != std::wstring::npos)
            pw.bytes[0] = 'X';
        salcrypt::Progress progress = [&](unsigned long long n, unsigned long long)
        { return command.find(L"cancel") == std::wstring::npos || n < 1024 * 1024; };
        if (command == L"aes" || command == L"chacha" || command == L"aes-cancel")
            salcrypt::Transform(engine, input, output, pw, command == L"chacha" ? salcrypt::Method::ChaCha : salcrypt::Method::AesGcm, false, progress);
        else if (command == L"decrypt" || command == L"decrypt-wrong" || command == L"decrypt-cancel")
            salcrypt::Transform(engine, input, output, pw, salcrypt::Method::AesGcm, true, progress);
        else if (command == L"verify" || command == L"verify-wrong")
            salcrypt::Verify(engine, input, pw, progress);
        else if (command == L"verify-original")
        {
            auto f = salcrypt::Identify(output, progress);
            salcrypt::Verify(engine, input, pw, progress, f.hash);
        }
        else if (command == L"7z" || command == L"zip")
        {
            std::vector<std::wstring> names;
            for (int i = 5; i < argc; ++i)
                names.push_back(argv[i]);
            auto fingerprints = salcrypt::Collect(input, names, progress);
            salcrypt::Archive(engine, input, names, output, pw, command == L"7z" ? salcrypt::Method::SevenZip : salcrypt::Method::Zip, progress, &fingerprints);
        }
        else if (command.find(L"tree") != std::wstring::npos)
        {
            std::vector<std::wstring> names;
            for (int i = 5; i < argc; ++i)
                names.push_back(argv[i]);
            auto tree = salcrypt::Collect(input, names, progress);
            if (command == L"tree-delete-new-file")
            {
                FILE* f = nullptr;
                _wfopen_s(&f, (input + L"\\" + names[0] + L"\\new-file.txt").c_str(), L"wb");
                if (!f)
                    throw std::runtime_error("Cannot create new-file test fixture");
                fputs("preserve new content", f);
                fclose(f);
                salcrypt::DeleteSelection(input, tree, progress);
            }
            else
            {
                salcrypt::TransformTree(engine, input, tree, output, pw, command.find(L"chacha") != std::wstring::npos ? salcrypt::Method::ChaCha : salcrypt::Method::AesGcm, command.find(L"decrypt") != std::wstring::npos, progress);
                if (command.find(L"delete") != std::wstring::npos)
                    salcrypt::DeleteSelection(input, tree, progress);
            }
        }
        else if (command == L"extract" || command == L"extract-wrong" || command == L"extract-cancel")
            salcrypt::ExtractArchive(engine, input, output, pw, progress);
        else if (command == L"delete" || command == L"delete-changed")
        {
            auto fingerprint = salcrypt::Identify(input, progress);
            if (command == L"delete-changed")
            {
                FILE* f = nullptr;
                _wfopen_s(&f, input.c_str(), L"ab");
                if (!f)
                    throw std::runtime_error("test mutation open failed");
                fputc(42, f);
                fclose(f);
            }
            salcrypt::DeleteVerifiedOriginal(input, fingerprint, progress);
        }
        else
            return 3;
        puts("PASS");
        return 0;
    }
    catch (const std::exception& e)
    {
        fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
