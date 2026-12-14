# libelectronic-id

![European Regional Development Fund](https://github.com/open-eid/DigiDoc4-Client/blob/master/client/images/EL_Regionaalarengu_Fond.png)

C++ library for performing cryptographic operations with electronic identification (eID) cards.

Currently supports Finnish, Estonian, Latvian and Lithuanian eID cards. Please
submit an issue if you want to request support for your country's eID card.

If possible, communicates with the eID card directly via PC/SC using APDUs
according to the card specification.

When APDU communication is not possible (e.g. Lithuanian eID), uses PKCS#11 and
requires the corresponding PKCS#11 module to be installed.

## Usage

Use `availableSupportedCards()` to get the supported cards currently connected.
It throws `AutoSelectFailed` if no supported card is available. To read the
authentication certificate from the first card:

    const auto card = electronic_id::availableSupportedCards().front();
    const auto certificate = card->getCertificate(electronic_id::CertificateType::AUTHENTICATION);

Use `waitForCards()` on a worker thread to wait for a supported card. Pass the
worker's `std::stop_token` as `stopToken`. Cancellation returns an empty list.
The callback returns `true` to retry or `false` to rethrow the exception.
This example waits for a supported card and propagates service failures.

    const auto cards = electronic_id::waitForCards(stopToken, [](std::exception_ptr error) {
        try {
            std::rethrow_exception(error);
        } catch (const electronic_id::AutoSelectFailed&) {
            return true;
        } catch (...) {
            return false;
        }
    });

See more examples in [tests](tests).

## Building

    apt install build-essential pkg-config cmake libgtest-dev valgrind libpcsclite-dev

    cmake -S . -B build # optionally with -DCMAKE_BUILD_TYPE=Debug
    cmake --build build # optionally with VERBOSE=1

## Testing

Build as described above, then run inside `build` directory:

    ctest --test-dir build # or 'valgrind --leak-check=full ctest --test-dir build'

`ctest` runs tests that use the _libscard-mock_ library to mock PC/SC API calls.

There are also integration tests that use the real operating system PC/SC
service, run them inside `build` directory with:

    ./build/libpcsc-cpp-test-integration

## Development guidelines

- Format code with `scripts/clang-format.sh` before committing
