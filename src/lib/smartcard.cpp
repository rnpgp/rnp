/*
 * Copyright (c) 2026 [Ribose Inc](https://www.ribose.com).
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1.  Redistributions of source code must retain the above copyright notice,
 *     this list of conditions and the following disclaimer.
 *
 * 2.  Redistributions in binary form must reproduce the above copyright notice,
 *     this list of conditions and the following disclaimer in the documentation
 *     and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "smartcard.hpp"
#include "smartcard_internal.hpp"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "enc_material.hpp"
#include "key.hpp"
#include "librepgp/stream-packet.h"
#include "crypto/mem.h"
#include "crypto/ec.h"
#include "crypto/ecdh.h"
#include "crypto/s2k.h"
#include "key_material.hpp"
#include "logging.h"

namespace rnp {
namespace smartcard {
namespace {

/* PC/SC types for the platform ABI: pcsc-lite uses `long` for LONG and `unsigned long`
 * for DWORD outside of macOS and Windows, where both are 32-bit. */
#if defined(_WIN32) || defined(__APPLE__)
typedef int32_t  scard_long_t;
typedef uint32_t scard_dword_t;
#else
typedef long          scard_long_t;
typedef unsigned long scard_dword_t;
#endif

struct scard_io_request {
    scard_dword_t dwProtocol;
    scard_dword_t cbPciLength;
};

constexpr scard_dword_t scard_scope_system = 2;
constexpr scard_dword_t scard_share_shared = 2;
constexpr scard_dword_t scard_protocol_t0 = 1;
constexpr scard_dword_t scard_protocol_t1 = 2;
constexpr scard_dword_t scard_leave_card = 0;
constexpr size_t        KDF_DATA_LENGTH_MIN = 90;
constexpr size_t        KDF_DATA_LENGTH_MAX = 110;

/* PC/SC functions use the Windows API calling convention (stdcall on 32-bit
 * Windows, ignored on x64/ARM64 and other platforms). */
#if defined(_WIN32)
#define SCARD_CALL WINAPI
#else
#define SCARD_CALL
#endif

typedef scard_long_t(SCARD_CALL *scard_establish_fn)(scard_dword_t,
                                                     const void *,
                                                     const void *,
                                                     scard_long_t *);
typedef scard_long_t(SCARD_CALL *scard_release_fn)(scard_long_t);
typedef scard_long_t(SCARD_CALL *scard_list_readers_fn)(scard_long_t,
                                                        const char *,
                                                        char *,
                                                        scard_dword_t *);
typedef scard_long_t(SCARD_CALL *scard_connect_fn)(
  scard_long_t, const char *, scard_dword_t, scard_dword_t, scard_long_t *, scard_dword_t *);
typedef scard_long_t(SCARD_CALL *scard_disconnect_fn)(scard_long_t, scard_dword_t);
typedef scard_long_t(SCARD_CALL *scard_transmit_fn)(scard_long_t,
                                                    const scard_io_request *,
                                                    const uint8_t *,
                                                    scard_dword_t,
                                                    scard_io_request *,
                                                    uint8_t *,
                                                    scard_dword_t *);

/* PC/SC library loaded at runtime so that builds need no PC/SC development
 * dependencies and work on systems without a smartcard stack. */
class Pcsc {
  public:
    scard_establish_fn    establish{};
    scard_release_fn      release{};
    scard_list_readers_fn list_readers{};
    scard_connect_fn      connect{};
    scard_disconnect_fn   disconnect{};
    scard_transmit_fn     transmit{};

    bool
    available() const
    {
        return establish && release && list_readers && connect && disconnect && transmit;
    }

    static const Pcsc &
    instance()
    {
        static const Pcsc pcsc;
        return pcsc;
    }

  private:
    Pcsc()
    {
#if defined(_WIN32)
        HMODULE lib = LoadLibraryA("WinSCard.dll");
        if (!lib) {
            lib = LoadLibraryA("winscard.dll");
        }
        if (!lib) {
            return;
        }
        establish =
          reinterpret_cast<scard_establish_fn>(GetProcAddress(lib, "SCardEstablishContext"));
        release =
          reinterpret_cast<scard_release_fn>(GetProcAddress(lib, "SCardReleaseContext"));
        list_readers =
          reinterpret_cast<scard_list_readers_fn>(GetProcAddress(lib, "SCardListReadersA"));
        if (!list_readers) {
            list_readers =
              reinterpret_cast<scard_list_readers_fn>(GetProcAddress(lib, "SCardListReaders"));
        }
        connect = reinterpret_cast<scard_connect_fn>(GetProcAddress(lib, "SCardConnectA"));
        if (!connect) {
            connect = reinterpret_cast<scard_connect_fn>(GetProcAddress(lib, "SCardConnect"));
        }
        disconnect =
          reinterpret_cast<scard_disconnect_fn>(GetProcAddress(lib, "SCardDisconnect"));
        transmit = reinterpret_cast<scard_transmit_fn>(GetProcAddress(lib, "SCardTransmit"));
#else
        const char *libs[] = {
#if defined(__APPLE__)
            "/System/Library/Frameworks/PCSC.framework/PCSC",
#endif
            "libpcsclite.so.1",
            "libpcsclite.so",
        };
        void *lib = nullptr;
        for (const char *name : libs) {
            lib = dlopen(name, RTLD_LAZY);
            if (lib) {
                break;
            }
        }
        if (!lib) {
            return;
        }
        establish = reinterpret_cast<scard_establish_fn>(dlsym(lib, "SCardEstablishContext"));
        release = reinterpret_cast<scard_release_fn>(dlsym(lib, "SCardReleaseContext"));
        list_readers = reinterpret_cast<scard_list_readers_fn>(dlsym(lib, "SCardListReaders"));
        connect = reinterpret_cast<scard_connect_fn>(dlsym(lib, "SCardConnect"));
        disconnect = reinterpret_cast<scard_disconnect_fn>(dlsym(lib, "SCardDisconnect"));
        transmit = reinterpret_cast<scard_transmit_fn>(dlsym(lib, "SCardTransmit"));
#endif
    }
};

class Card {
  public:
    scard_long_t  ctx{};
    scard_long_t  handle{};
    scard_dword_t proto{};
    bool          ctx_open{false};
    bool          card_open{false};

    Card() = default;
    Card(const Card &) = delete;
    Card &operator=(const Card &) = delete;

    ~Card()
    {
        close();
    }

    void
    close_card()
    {
        if (card_open) {
            Pcsc::instance().disconnect(handle, scard_leave_card);
            card_open = false;
        }
        handle = 0;
        proto = 0;
    }

    void
    close()
    {
        close_card();
        if (ctx_open) {
            Pcsc::instance().release(ctx);
            ctx_open = false;
        }
        ctx = 0;
    }
};

bool
transceive(Card &card, const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp)
{
    const Pcsc &     p = Pcsc::instance();
    scard_io_request pci{card.proto, static_cast<scard_dword_t>(sizeof(scard_io_request))};
    resp.resize(65540);
    scard_dword_t len = static_cast<scard_dword_t>(resp.size());
    scard_long_t  ret = p.transmit(card.handle,
                                  &pci,
                                  cmd.data(),
                                  static_cast<scard_dword_t>(cmd.size()),
                                  nullptr,
                                  resp.data(),
                                  &len);
    if (ret != 0) {
        resp.clear();
        return false;
    }
    resp.resize(len);
    return true;
}

} // namespace

bool
parse_tlvs(const uint8_t *data, size_t len, std::vector<Tlv> &tlvs)
{
    size_t pos = 0;
    while (pos < len) {
        if (pos >= len) {
            return false;
        }
        uint16_t tag = data[pos++];
        if ((tag & 0x1f) == 0x1f) {
            if (pos >= len) {
                return false;
            }
            tag = static_cast<uint16_t>((tag << 8) | data[pos++]);
        }
        if (pos >= len) {
            return false;
        }
        size_t l = data[pos++];
        if (l & 0x80) {
            size_t n = l & 0x7f;
            if (!n || (n > 2) || (pos + n > len)) {
                return false;
            }
            l = 0;
            for (size_t i = 0; i < n; i++) {
                l = (l << 8) | data[pos++];
            }
        }
        if (pos + l > len) {
            return false;
        }
        Tlv tlv;
        tlv.tag = tag;
        tlv.value.assign(data + pos, data + pos + l);
        tlvs.push_back(std::move(tlv));
        pos += l;
    }
    return true;
}

const Tlv *
find_tlv(const std::vector<Tlv> &tlvs, uint16_t tag)
{
    for (const auto &tlv : tlvs) {
        if (tlv.tag == tag) {
            return &tlv;
        }
    }
    return nullptr;
}

void
parse_key_attr(const std::vector<uint8_t> &val, KeyAttr &attr)
{
    if (val.empty()) {
        return;
    }
    attr.raw = val;
    attr.alg = val[0];
    if ((val[0] == 1) && (val.size() >= 5)) {
        attr.rsa_bits = static_cast<uint16_t>((val[1] << 8) | val[2]);
        attr.rsa_e_bits = static_cast<uint16_t>((val[3] << 8) | val[4]);
        attr.rsa_format = val.size() > 5 ? val[5] : 0;
    } else if (val.size() > 1) {
        attr.oid.assign(val.begin() + 1, val.end());
    }
}

void
parse_historical(const std::vector<uint8_t> &hb, CardInfo &info)
{
    if ((hb.size() < 4) || hb[0]) {
        return;
    }
    size_t remaining = hb.size() - 1 - 3;
    size_t pos = 1;
    while (remaining) {
        uint8_t  bt = hb[pos];
        unsigned tag = (bt & 0xf0) >> 4;
        unsigned l = bt & 0x0f;
        if (l + 1 > remaining) {
            break;
        }
        pos++;
        remaining--;
        if ((tag == 7) && (l == 3)) {
            info.cmd_chaining = !!(hb[pos + 2] & 0x80);
            info.ext_lc_le = !!(hb[pos + 2] & 0x40);
        }
        pos += l;
        remaining -= l;
    }
}

bool
parse_card_info(const std::vector<uint8_t> &data, CardInfo &info)
{
    std::vector<Tlv> outer;
    if (!parse_tlvs(data.data(), data.size(), outer)) {
        return false;
    }
    const Tlv *t6e = find_tlv(outer, 0x6E);
    if (!t6e) {
        return false;
    }
    std::vector<Tlv> top;
    if (!parse_tlvs(t6e->value.data(), t6e->value.size(), top)) {
        return false;
    }
    const Tlv *taid = nullptr;
    const Tlv *thistorical = nullptr;
    const Tlv *tdisc = nullptr;
    for (const auto &tlv : top) {
        switch (tlv.tag) {
        case 0x4F:
            taid = &tlv;
            break;
        case 0x5F52:
            thistorical = &tlv;
            break;
        case 0x73:
            tdisc = &tlv;
            break;
        default:
            break;
        }
    }
    if (!taid || (taid->value.size() < 16)) {
        return false;
    }
    info.aid = taid->value;
    if (thistorical) {
        parse_historical(thistorical->value, info);
    }
    if (!tdisc) {
        return false;
    }
    std::vector<Tlv> disc;
    if (!parse_tlvs(tdisc->value.data(), tdisc->value.size(), disc)) {
        return false;
    }
    if (const Tlv *t = find_tlv(disc, 0xC1)) {
        parse_key_attr(t->value, info.attrs[0]);
    }
    if (const Tlv *t = find_tlv(disc, 0xC2)) {
        parse_key_attr(t->value, info.attrs[1]);
    }
    if (const Tlv *t = find_tlv(disc, 0xC3)) {
        parse_key_attr(t->value, info.attrs[2]);
    }
    const Tlv *fprtlv = find_tlv(disc, 0xC5);
    if (fprtlv && (fprtlv->value.size() >= 60)) {
        for (size_t i = 0; i < 3; i++) {
            const uint8_t *fpr = fprtlv->value.data() + i * 20;
            if (std::any_of(fpr, fpr + 20, [](uint8_t b) { return b != 0; })) {
                info.has_fprs[i] = true;
                info.fprs[i].assign(fpr, fpr + 20);
            }
        }
    }
    return true;
}

bool
serial_matches(const CardInfo &info, const std::vector<uint8_t> &serial)
{
    if (info.aid.size() != serial.size()) {
        return false;
    }
    if (info.aid == serial) {
        return true;
    }
    /* GnuPG serializes the OpenPGP AID as card serial with the application version
     * bytes zeroed (see app.c / app-openpgp.c in GnuPG). */
    if (info.aid.size() >= 8) {
        std::vector<uint8_t> zeroed = info.aid;
        zeroed[6] = 0;
        zeroed[7] = 0;
        if (zeroed == serial) {
            return true;
        }
    }
    return false;
}

bool
attr_supports_key(const KeyAttr &attr, pgp_pubkey_alg_t alg)
{
    switch (alg) {
    case PGP_PKA_RSA:
    case PGP_PKA_RSA_ENCRYPT_ONLY:
    case PGP_PKA_RSA_SIGN_ONLY:
        return attr.alg == 1;
    case PGP_PKA_ECDH:
        return attr.alg == 18;
    case PGP_PKA_ECDSA:
        return attr.alg == 19;
    case PGP_PKA_EDDSA:
#if defined(ENABLE_CRYPTO_REFRESH)
    case PGP_PKA_ED25519:
#endif
        return attr.alg == 22;
    default:
        return false;
    }
}

std::vector<uint8_t>
digest_info_prefix(pgp_hash_alg_t halg)
{
    switch (halg) {
    case PGP_HASH_SHA1:
        return rnp::hex_to_bin("3021300906052b0e03021a05000414");
    case PGP_HASH_RIPEMD:
        return rnp::hex_to_bin("3021300906052b2403020105000414");
    case PGP_HASH_SHA224:
        return rnp::hex_to_bin("302d300d06096086480165030402040500041c");
    case PGP_HASH_SHA256:
        return rnp::hex_to_bin("3031300d060960864801650304020105000420");
    case PGP_HASH_SHA384:
        return rnp::hex_to_bin("3041300d060960864801650304020205000430");
    case PGP_HASH_SHA512:
        return rnp::hex_to_bin("3051300d060960864801650304020305000440");
    default:
        return {};
    }
}

/* Upper bound on GET RESPONSE (61xx) continuation rounds for one APDU. */
constexpr size_t MAX_GET_RESPONSE_ROUNDS = 256;

bool
apdu_encode(uint8_t                     ins,
            uint8_t                     p1,
            uint8_t                     p2,
            const std::vector<uint8_t> &data,
            size_t                      le,
            std::vector<uint8_t> &      cmd)
{
    if (data.size() > 0xFFFF) {
        return false;
    }
    cmd.clear();
    const bool extended = (data.size() > 254) || (le > 256);
    cmd.reserve(data.size() + 12);
    cmd.push_back(0x00);
    cmd.push_back(ins);
    cmd.push_back(p1);
    cmd.push_back(p2);
    if (!extended) {
        if (!data.empty()) {
            cmd.push_back(static_cast<uint8_t>(data.size()));
            cmd.insert(cmd.end(), data.begin(), data.end());
        }
        if (le) {
            cmd.push_back(le >= 256 ? 0x00 : static_cast<uint8_t>(le));
        }
    } else {
        /* extended length is only used together with command data */
        if (data.empty()) {
            return false;
        }
        cmd.push_back(0x00);
        cmd.push_back(static_cast<uint8_t>((data.size() >> 8) & 0xff));
        cmd.push_back(static_cast<uint8_t>(data.size() & 0xff));
        cmd.insert(cmd.end(), data.begin(), data.end());
        const uint16_t le16 = le >= 65536 ? 0 : static_cast<uint16_t>(le);
        cmd.push_back(static_cast<uint8_t>(le16 >> 8));
        cmd.push_back(static_cast<uint8_t>(le16 & 0xff));
    }
    return true;
}

bool
apdu_transact(const transceive_fn &       io,
              uint8_t                     ins,
              uint8_t                     p1,
              uint8_t                     p2,
              const std::vector<uint8_t> &data,
              size_t                      le,
              ApduResult &                out)
{
    std::vector<uint8_t> cmd;
    std::vector<uint8_t> resp;
    size_t               cur_le = le;
    /* A 6Cxx status reports the exact number of response bytes available for
     * the wrong Le that was sent; retry once with that length. */
    for (int attempt = 0; attempt < 2; attempt++) {
        if (!apdu_encode(ins, p1, p2, data, cur_le, cmd)) {
            return false;
        }
        resp.clear();
        if (!io(cmd, resp) || resp.size() < 2) {
            return false;
        }
        const uint16_t sw = static_cast<uint16_t>((resp[resp.size() - 2] << 8) | resp.back());
        if (((sw & 0xFF00) == 0x6C00) && (attempt == 0)) {
            const uint8_t exact = static_cast<uint8_t>(sw & 0xFF);
            cur_le = exact ? exact : 256;
            continue;
        }
        break;
    }
    /* fetch remaining response data */
    size_t rounds = 0;
    while ((resp.size() >= 2) && (resp[resp.size() - 2] == 0x61)) {
        /* a broken or malicious card can keep answering 61xx without data */
        if (++rounds > MAX_GET_RESPONSE_ROUNDS) {
            return false;
        }
        uint8_t              more = resp.back();
        std::vector<uint8_t> r2;
        resp.resize(resp.size() - 2);
        std::vector<uint8_t> gr = {0x00, 0xC0, 0x00, 0x00, more};
        if (!io(gr, r2) || r2.size() < 2) {
            return false;
        }
        if (resp.size() + r2.size() > 65538) {
            return false;
        }
        resp.insert(resp.end(), r2.begin(), r2.end());
    }
    out.sw = static_cast<uint16_t>((resp[resp.size() - 2] << 8) | resp.back());
    out.data.assign(resp.begin(), resp.end() - 2);
    return true;
}

namespace {

bool
send_apdu(Card &                      card,
          uint8_t                     ins,
          uint8_t                     p1,
          uint8_t                     p2,
          const std::vector<uint8_t> &data,
          size_t                      le,
          ApduResult &                out)
{
    return apdu_transact(
      [&card](const std::vector<uint8_t> &cmd, std::vector<uint8_t> &resp) {
          return transceive(card, cmd, resp);
      },
      ins,
      p1,
      p2,
      data,
      le,
      out);
}

bool
read_card_info(Card &card, CardInfo &info)
{
    ApduResult res;
    if (!send_apdu(card, 0xCA, 0x00, 0x6E, {}, 256, res)) {
        return false;
    }
    if (!res.ok() && (res.sw != 0x6A88)) {
        return false;
    }
    if (!res.ok() && (res.sw == 0x6A88)) {
        /* Some cards cannot return 6E directly, fall back to the AID */
        if (!send_apdu(card, 0xCA, 0x00, 0x4F, {}, 256, res) || !res.ok()) {
            return false;
        }
        info.aid = res.data;
        return info.aid.size() >= 16;
    }
    return parse_card_info(res.data, info);
}

bool
select_application(Card &card)
{
    /* The OpenPGP AID prefix D27600012401; P2=0x00 is understood by OpenPGP cards
     * (P2=0x0C also works on most of them). */
    static const uint8_t aid[] = {0xD2, 0x76, 0x00, 0x01, 0x24, 0x01};
    ApduResult           res;
    if (send_apdu(
          card, 0xA4, 0x04, 0x00, std::vector<uint8_t>(aid, aid + sizeof(aid)), 0, res)) {
        if (res.ok()) {
            return true;
        }
    }
    return send_apdu(
             card, 0xA4, 0x04, 0x0C, std::vector<uint8_t>(aid, aid + sizeof(aid)), 0, res) &&
           res.ok();
}

bool
stub_serial(const rnp::Key &key, std::vector<uint8_t> &serial)
{
    if (!key.is_on_token()) {
        return false;
    }
    const pgp_s2k_t &s2k = key.pkt().sec_protection.s2k;
    size_t           len = s2k.gpg_serial_len;
    if (len > sizeof(s2k.gpg_serial)) {
        len = sizeof(s2k.gpg_serial);
    }
    if (!len) {
        return false;
    }
    serial.assign(s2k.gpg_serial, s2k.gpg_serial + len);
    return true;
}

int
match_slot(const CardInfo &info, const rnp::Key &key, pgp_op_t op)
{
    const auto &fp = key.fp();
    if (fp.size() == 20) {
        std::vector<uint8_t> fpv(fp.data(), fp.data() + fp.size());
        for (int i = 0; i < 3; i++) {
            if (info.has_fprs[i] && (info.fprs[i] == fpv) &&
                attr_supports_key(info.attrs[i], key.alg())) {
                return i;
            }
        }
    }
    int slot = -1;
    if (op == PGP_OP_DECRYPT) {
        slot = 1;
    } else if ((op == PGP_OP_SIGN) || (op == PGP_OP_CERTIFY)) {
        slot = 0;
    }
    if ((slot >= 0) && attr_supports_key(info.attrs[slot], key.alg())) {
        return slot;
    }
    return -1;
}

bool
find_key_card(const rnp::Key &key, pgp_op_t op, Card &card, int &slot, CardInfo &info)
{
    std::vector<uint8_t> serial;
    if (!stub_serial(key, serial)) {
        return false;
    }
    const Pcsc &pcsc = Pcsc::instance();
    if (!pcsc.available()) {
        return false;
    }
    if (pcsc.establish(scard_scope_system, nullptr, nullptr, &card.ctx) != 0) {
        return false;
    }
    card.ctx_open = true;

    scard_dword_t len = 0;
    pcsc.list_readers(card.ctx, nullptr, nullptr, &len);
    if (!len) {
        card.close();
        return false;
    }
    std::vector<char> readers(len + 2, 0);
    if (pcsc.list_readers(card.ctx, nullptr, readers.data(), &len) != 0) {
        card.close();
        return false;
    }

    bool matched = false;
    for (const char *name = readers.data(); *name; name += strlen(name) + 1) {
        if (pcsc.connect(card.ctx,
                         name,
                         scard_share_shared,
                         scard_protocol_t1 | scard_protocol_t0,
                         &card.handle,
                         &card.proto) != 0) {
            continue;
        }
        card.card_open = true;
        info = CardInfo{};
        slot = -1;
        if (select_application(card) && read_card_info(card, info) &&
            serial_matches(info, serial)) {
            slot = match_slot(info, key, op);
            if (slot >= 0) {
                matched = true;
                break;
            }
        }
        card.close_card();
    }
    if (!matched) {
        card.close();
    }
    return matched;
}

rnp_result_t
verify_user_pin(Card &                         card,
                uint8_t                        p2,
                const rnp::Key &               key,
                pgp_op_t                       op,
                const pgp_password_provider_t &provider)
{
    /* A card with PIN KDF enabled expects the hashed PIN. Fetch the KDF data
     * object first so that an unsupported KDF is rejected before touching the
     * PIN retry counter. */
    ApduResult kdf;
    const bool has_kdf = send_apdu(card, 0xCA, 0x00, 0xF9, {}, 256, kdf) && kdf.ok() &&
                         (kdf.data.size() >= KDF_DATA_LENGTH_MIN) && (kdf.data[2] == 0x03);

    char               pin[MAX_PASSWORD_LENGTH] = {0};
    pgp_password_ctx_t pctx(op, &key);
    if (!pgp_request_password(&provider, &pctx, pin, sizeof(pin))) {
        return RNP_ERROR_BAD_PASSWORD;
    }
    size_t pinlen = 0;
    while ((pinlen < sizeof(pin)) && pin[pinlen]) {
        pinlen++;
    }
    /* OpenPGP cards accept PINs up to 127 octets; do not send an invalid PIN that the
     * card would reject and count against the retry counter. */
    if (!pinlen || (pinlen > 127)) {
        secure_clear(pin, sizeof(pin));
        return RNP_ERROR_BAD_PASSWORD;
    }
    std::vector<uint8_t> data;
    if (has_kdf) {
        if (!derive_pin_hash(kdf.data.data(), kdf.data.size(), p2, pin, data)) {
            secure_clear(pin, sizeof(pin));
            return RNP_ERROR_NOT_SUPPORTED;
        }
    } else {
        data.assign(pin, pin + pinlen);
    }
    secure_clear(pin, sizeof(pin));

    ApduResult res;
    bool       sent = send_apdu(card, 0x20, 0x00, p2, data, 0, res);
    secure_clear(data.data(), data.size());
    if (!sent) {
        return RNP_ERROR_BAD_PASSWORD;
    }
    if (res.ok()) {
        return RNP_SUCCESS;
    }
    RNP_LOG("smartcard PIN verification failed: SW=%04X", (unsigned) res.sw);
    return RNP_ERROR_BAD_PASSWORD;
}

} // namespace

bool
pcsc_available()
{
    return Pcsc::instance().available();
}

bool
derive_pin_hash(
  const uint8_t *kdf, size_t kdf_len, uint8_t p2, const char *pin, std::vector<uint8_t> &out)
{
    if (!kdf || !pin) {
        return false;
    }
    /* OpenPGP card KDF data object: length 90, or 110 when separate salts are
     * provided for the admin PIN. Byte 2 is the hash algorithm (0x03 = SHA-256),
     * bytes 8..11 are the iteration count (big-endian) and the 8-octet salt
     * follows the fixed fields. */
    if (((kdf_len != KDF_DATA_LENGTH_MIN) && (kdf_len != KDF_DATA_LENGTH_MAX)) ||
        (kdf[2] != 0x03)) {
        return false;
    }
    const uint32_t count =
      (static_cast<uint32_t>(kdf[8]) << 24) | (static_cast<uint32_t>(kdf[9]) << 16) |
      (static_cast<uint32_t>(kdf[10]) << 8) | static_cast<uint32_t>(kdf[11]);
    if (!count) {
        return false;
    }
    size_t salt_index = 14;
    if (kdf_len == KDF_DATA_LENGTH_MAX) {
        uint8_t chv = (p2 >= 0x80) ? static_cast<uint8_t>(p2 - 0x80) : 0;
        if (chv == 3) {
            salt_index = 34;
        } else if (chv == 0) {
            salt_index = 24;
        }
    }
    if (salt_index + 8 > kdf_len) {
        return false;
    }
    uint8_t hash[32] = {0};
    if (pgp_s2k_iterated(PGP_HASH_SHA256, hash, sizeof(hash), pin, kdf + salt_index, count)) {
        secure_clear(hash, sizeof(hash));
        return false;
    }
    out.assign(hash, hash + sizeof(hash));
    secure_clear(hash, sizeof(hash));
    return true;
}

bool
key_available(const rnp::Key &key, pgp_op_t op)
{
    Card     card;
    int      slot = -1;
    CardInfo info;
    return find_key_card(key, op, card, slot, info);
}

rnp_result_t
sign(const rnp::Key &               key,
     pgp_hash_alg_t                 halg,
     const std::vector<uint8_t> &   digest,
     const pgp_password_provider_t &password_provider,
     std::vector<uint8_t> &         raw_sig)
{
    Card     card;
    int      slot = -1;
    CardInfo info;
    if (!find_key_card(key, PGP_OP_SIGN, card, slot, info)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }

    const auto           alg = key.alg();
    std::vector<uint8_t> data;
    size_t               le = 256;
    if ((alg == PGP_PKA_RSA) || (alg == PGP_PKA_RSA_SIGN_ONLY)) {
        data = digest_info_prefix(halg);
        if (data.empty()) {
            RNP_LOG("smartcard signing does not support hash algorithm %d", (int) halg);
            return RNP_ERROR_NOT_SUPPORTED;
        }
        data.insert(data.end(), digest.begin(), digest.end());
        le = info.attrs[slot].rsa_bits / 8;
        if (!le) {
            le = (key.material()->bits() + 7) / 8;
        }
    } else if ((alg == PGP_PKA_ECDSA) || (alg == PGP_PKA_EDDSA)
#if defined(ENABLE_CRYPTO_REFRESH)
               || (alg == PGP_PKA_ED25519)
#endif
    ) {
        data = digest;
    } else {
        RNP_LOG("smartcard signing is not supported for algorithm %d", (int) alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }

    rnp_result_t ret = verify_user_pin(card, 0x81, key, PGP_OP_SIGN, password_provider);
    if (ret) {
        return ret;
    }

    ApduResult res;
    if (!send_apdu(card, 0x2A, 0x9E, 0x9A, data, le, res)) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    if (!res.ok()) {
        RNP_LOG("smartcard signature failed: SW=%04X", (unsigned) res.sw);
        if (res.sw == 0x6982) {
            return RNP_ERROR_BAD_PASSWORD;
        }
        return RNP_ERROR_SIGNING_FAILED;
    }
    raw_sig = std::move(res.data);
    return RNP_SUCCESS;
}

rnp_result_t
signer_cb(void *         app_ctx,
          const uint8_t *fingerprint,
          size_t         fingerprint_len,
          uint8_t        key_alg,
          uint8_t        hash_alg,
          const uint8_t *hash,
          size_t         hash_len,
          uint8_t **     sig_out,
          size_t *       sig_len_out)
{
    (void) fingerprint;
    (void) fingerprint_len;
    (void) key_alg;
    auto *               ctx = static_cast<SignerContext *>(app_ctx);
    std::vector<uint8_t> digest(hash, hash + hash_len);
    std::vector<uint8_t> raw;
    auto                 ret = rnp::smartcard::sign(
      *ctx->key, static_cast<pgp_hash_alg_t>(hash_alg), digest, *ctx->password_provider, raw);
    if (ret) {
        return ret;
    }
    if (raw.empty()) {
        return RNP_ERROR_SIGNING_FAILED;
    }
    auto buf = static_cast<uint8_t *>(malloc(raw.size()));
    if (!buf) {
        return RNP_ERROR_OUT_OF_MEMORY;
    }
    memcpy(buf, raw.data(), raw.size());
    *sig_out = buf;
    *sig_len_out = raw.size();
    return RNP_SUCCESS;
}

rnp_result_t
decrypt_session_key(const rnp::Key &               key,
                    const pgp_pk_sesskey_t &       sesskey,
                    const pgp::EncMaterial &       encmaterial,
                    const pgp_password_provider_t &password_provider,
                    rnp::secure_bytes &            out)
{
    Card     card;
    int      slot = -1;
    CardInfo info;
    if (!find_key_card(key, PGP_OP_DECRYPT, card, slot, info)) {
        return RNP_ERROR_KEY_ON_TOKEN;
    }

    std::vector<uint8_t>        req;
    size_t                      le = 256;
    bool                        is_ecdh = false;
    size_t                      field = 0;
    const pgp::ECDHEncMaterial *ecdh_mat = nullptr;
    pgp::ec::Key                eckey{};

    if ((sesskey.alg == PGP_PKA_RSA) || (sesskey.alg == PGP_PKA_RSA_ENCRYPT_ONLY)) {
        auto rsa = dynamic_cast<const pgp::RSAEncMaterial *>(&encmaterial);
        if (!rsa) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        size_t modlen = info.attrs[slot].rsa_bits / 8;
        if (!modlen) {
            modlen = (key.material()->bits() + 7) / 8;
        }
        if (!modlen || (rsa->enc.m.size() > modlen)) {
            return RNP_ERROR_DECRYPT_FAILED;
        }
        req.reserve(modlen + 1);
        req.push_back(0x00); /* padding indicator */
        req.insert(req.end(), modlen - rsa->enc.m.size(), 0x00);
        req.insert(req.end(), rsa->enc.m.data(), rsa->enc.m.data() + rsa->enc.m.size());
        le = modlen;
    } else if (sesskey.alg == PGP_PKA_ECDH) {
        ecdh_mat = dynamic_cast<const pgp::ECDHEncMaterial *>(&encmaterial);
        auto km = dynamic_cast<const pgp::ECDHKeyMaterial *>(key.material());
        if (!ecdh_mat || !km) {
            return RNP_ERROR_BAD_PARAMETERS;
        }
        eckey.curve = key.curve();
        eckey.kdf_hash_alg = km->kdf_hash_alg();
        eckey.key_wrap_alg = km->key_wrap_alg();
        auto curve_desc = pgp::ec::Curve::get(eckey.curve);
        if (!curve_desc) {
            return RNP_ERROR_NOT_SUPPORTED;
        }
        field = curve_desc->bytes();
        if (!field) {
            return RNP_ERROR_NOT_SUPPORTED;
        }
        /* ephemeral point as expected by the OpenPGP card (raw for Curve25519,
         * uncompressed point otherwise) */
        std::vector<uint8_t> point(ecdh_mat->enc.p.data(),
                                   ecdh_mat->enc.p.data() + ecdh_mat->enc.p.size());
        if (eckey.curve == PGP_CURVE_25519) {
            if ((point.size() == 33) && (point[0] == 0x40)) {
                point.erase(point.begin());
            }
            if (point.size() < field) {
                point.insert(point.begin(), field - point.size(), 0x00);
            }
            if (point.size() != field) {
                return RNP_ERROR_DECRYPT_FAILED;
            }
        }
        auto append_len = [](std::vector<uint8_t> &buf, size_t len) {
            if (len < 0x80) {
                buf.push_back(static_cast<uint8_t>(len));
            } else if (len < 0x100) {
                buf.push_back(0x81);
                buf.push_back(static_cast<uint8_t>(len));
            } else {
                buf.push_back(0x82);
                buf.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
                buf.push_back(static_cast<uint8_t>(len & 0xff));
            }
        };
        std::vector<uint8_t> do86;
        do86.push_back(0x86);
        append_len(do86, point.size());
        do86.insert(do86.end(), point.begin(), point.end());
        std::vector<uint8_t> do7f49 = {0x7F, 0x49};
        append_len(do7f49, do86.size());
        do7f49.insert(do7f49.end(), do86.begin(), do86.end());
        req.push_back(0xA6);
        append_len(req, do7f49.size());
        req.insert(req.end(), do7f49.begin(), do7f49.end());
        is_ecdh = true;
    } else {
        RNP_LOG("smartcard decryption is not supported for algorithm %d", (int) sesskey.alg);
        return RNP_ERROR_NOT_SUPPORTED;
    }

    rnp_result_t ret = verify_user_pin(card, 0x82, key, PGP_OP_DECRYPT, password_provider);
    if (ret) {
        return ret;
    }

    ApduResult res;
    if (!send_apdu(card, 0x2A, 0x80, 0x86, req, le, res)) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (!res.ok()) {
        RNP_LOG("smartcard decryption failed: SW=%04X", (unsigned) res.sw);
        if (res.sw == 0x6982) {
            return RNP_ERROR_BAD_PASSWORD;
        }
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (!is_ecdh) {
        if (res.data.empty()) {
            return RNP_ERROR_DECRYPT_FAILED;
        }
        out.assign(res.data.begin(), res.data.end());
        secure_clear(res.data.data(), res.data.size());
        return RNP_SUCCESS;
    }

    /* ECDH: the card returns the shared secret (possibly with a point prefix). */
    rnp::secure_bytes sec(res.data.begin(), res.data.end());
    secure_clear(res.data.data(), res.data.size());
    if (sec.size() == field + 1) {
        uint8_t prefix = sec[0];
        if ((prefix == 0x40) || (prefix == 0x41) || (prefix == 0x04) ||
            ((prefix & ~1) == 0x02)) {
            sec.erase(sec.begin());
        }
    }
    if (sec.size() > field) {
        return RNP_ERROR_DECRYPT_FAILED;
    }
    if (sec.size() < field) {
        sec.insert(sec.begin(), field - sec.size(), 0x00);
    }
    return pgp::ecdh::decrypt_pkcs5_with_secret(out, ecdh_mat->enc, eckey, sec);
}

} // namespace smartcard
} // namespace rnp
