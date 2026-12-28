# Arylic update- and UART-tool evidence

The owner-provided Windows UART tool was **not executed**. No vendor binary
or device identifiers are distributed in this repository.

## Update Tool 1.1.8

Owner's screenshot of a successful connection to a WiiM Ultra showed
project `WiiM_Ultra` and firmware `Linkplay.5.2.836052`. This is evidence
of read-side compatibility only; not evidence of firmware-upload/update
compatibility or shared signing. Static strings in the earlier provided
update program include `getStatusEx`, `GetUpdateServer`, and project/status
UI labels. The monitoring service records the read-only API project ID,
private project, build name and branch where advertised, not a guessed
cloud project ID. The tool also has update/write functions; none are invoked.

## uart_passthrough_test.exe

- SHA-256: `e99bbef62042d264213e57d1684548138d6d6b0208655cb5c754a474cc3e5676`
- 1,766,400 bytes; PE32 x86 Windows GUI.
- Static import table: WS2_32.dll; socket operations, including connect,
  send and recv. Static disassembly at virtual address 0x401470 uses
  decimal 8899 (0x22c3) as argument to htons before connect. Socket type
  is AF_INET/SOCK_STREAM/IPPROTO_TCP.
- The [official Arylic TCP API](https://developer.arylic.com/tcpapi/)
  documents 8899 TCP and status example uart_pass_port=8899.
- [Arylic forum usage](https://forum.arylic.com/t/uart-changing-ssid-of-mini-v4/4048)
  corroborates the UART-passthrough tool for normal board control.
- The owner's WiiM Ultra status advertised uart_pass_port=0 and
  communication_port=8819. Port 8819 is a distinct interface and must not
  be treated as UART 8899. No evidence that this passthrough is active on
  modern WiiM; no evidence it is a shell or provides filesystem/firmware download.
- All monitoring is read-only HTTP status. No UART payload, open-port scan,
  firmware flashing, credential handling, or permission bypass is performed.
