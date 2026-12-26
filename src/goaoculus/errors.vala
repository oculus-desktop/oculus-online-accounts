/*
 * Oculus Desktop accounts. SPDX-License-Identifier: LGPL-2.0-or-later
 */
namespace GoaOculus {
    public errordomain Error {
        /* Something went wrong that another try may not repeat */
        FAILED,
        /* The server, or this computer's rules, say no */
        NOT_AUTHORIZED
    }
}
