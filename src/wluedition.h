/* Edition gate for the Windows 10/11 installers: client editions that Microsoft has stopped servicing only. */
#ifndef WLU_EDITION_H
#define WLU_EDITION_H
/* Returns NULL if the edition may be patched, otherwise a short reason. product_type: 1 = workstation, 2/3 = server, 0 = unknown.
 * Fails closed: an unreadable edition (NULL/empty EditionID) is blocked. */
const char *wlu_edition_blocked(const char *edition_id, const char *product_name, const char *install_type, int product_type);
#endif
