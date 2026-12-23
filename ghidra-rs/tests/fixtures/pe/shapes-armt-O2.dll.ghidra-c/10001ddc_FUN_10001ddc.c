
/* WARNING: Removing unreachable block (ram,0x10001e4c) */
/* WARNING: Removing unreachable block (ram,0x10001e50) */
/* WARNING: Removing unreachable block (ram,0x10001e58) */
/* WARNING: Removing unreachable block (ram,0x10001e60) */
/* WARNING: Removing unreachable block (ram,0x10001e6a) */
/* WARNING: Removing unreachable block (ram,0x10001e6c) */
/* WARNING: Removing unreachable block (ram,0x10001e72) */
/* WARNING: Removing unreachable block (ram,0x10001e76) */
/* WARNING: Removing unreachable block (ram,0x10001ef2) */
/* WARNING: Removing unreachable block (ram,0x10001ef8) */
/* WARNING: Removing unreachable block (ram,0x10001f00) */
/* WARNING: Removing unreachable block (ram,0x10001f1e) */
/* WARNING: Removing unreachable block (ram,0x10001f2e) */
/* WARNING: Removing unreachable block (ram,0x10001f46) */
/* WARNING: Removing unreachable block (ram,0x10001f54) */
/* WARNING: Removing unreachable block (ram,0x10001f56) */
/* WARNING: Removing unreachable block (ram,0x10001f32) */
/* WARNING: Removing unreachable block (ram,0x10001f36) */
/* WARNING: Removing unreachable block (ram,0x10001f40) */
/* WARNING: Removing unreachable block (ram,0x10001f44) */
/* WARNING: Removing unreachable block (ram,0x10001f58) */
/* WARNING: Removing unreachable block (ram,0x10001f5a) */
/* WARNING: Removing unreachable block (ram,0x10001f6a) */
/* WARNING: Removing unreachable block (ram,0x10001f78) */
/* WARNING: Removing unreachable block (ram,0x10001f7a) */
/* WARNING: Removing unreachable block (ram,0x10001f80) */
/* WARNING: Removing unreachable block (ram,0x10001fa2) */
/* WARNING: Removing unreachable block (ram,0x10001fb8) */
/* WARNING: Removing unreachable block (ram,0x10001fc4) */
/* WARNING: Removing unreachable block (ram,0x1000201a) */
/* WARNING: Removing unreachable block (ram,0x10001ff8) */
/* WARNING: Removing unreachable block (ram,0x10002006) */
/* WARNING: Removing unreachable block (ram,0x1000200e) */
/* WARNING: Removing unreachable block (ram,0x10002018) */
/* WARNING: Removing unreachable block (ram,0x10002000) */
/* WARNING: Removing unreachable block (ram,0x1000201c) */
/* WARNING: Removing unreachable block (ram,0x100020be) */
/* WARNING: Removing unreachable block (ram,0x10002026) */
/* WARNING: Removing unreachable block (ram,0x1000205c) */
/* WARNING: Removing unreachable block (ram,0x10002068) */
/* WARNING: Removing unreachable block (ram,0x10002074) */
/* WARNING: Removing unreachable block (ram,0x1000207e) */
/* WARNING: Removing unreachable block (ram,0x10002086) */
/* WARNING: Removing unreachable block (ram,0x10002082) */
/* WARNING: Removing unreachable block (ram,0x10002088) */
/* WARNING: Removing unreachable block (ram,0x100020a4) */
/* WARNING: Removing unreachable block (ram,0x100020ae) */
/* WARNING: Removing unreachable block (ram,0x100020cc) */
/* WARNING: Removing unreachable block (ram,0x100020e2) */
/* WARNING: Removing unreachable block (ram,0x10001f8e) */
/* WARNING: Removing unreachable block (ram,0x10001f9e) */
/* WARNING: Removing unreachable block (ram,0x10001f92) */
/* WARNING: Removing unreachable block (ram,0x10001f0e) */
/* WARNING: Removing unreachable block (ram,0x10001f96) */
/* WARNING: Removing unreachable block (ram,0x10001f9a) */
/* WARNING: Removing unreachable block (ram,0x10001f10) */
/* WARNING: Removing unreachable block (ram,0x10001f18) */
/* WARNING: Removing unreachable block (ram,0x10001e78) */
/* WARNING: Removing unreachable block (ram,0x10001e7c) */
/* WARNING: Removing unreachable block (ram,0x10001e8a) */
/* WARNING: Removing unreachable block (ram,0x10001ea4) */
/* WARNING: Removing unreachable block (ram,0x10001eac) */
/* WARNING: Removing unreachable block (ram,0x10001ecc) */
/* WARNING: Removing unreachable block (ram,0x10001ed2) */
/* WARNING: Removing unreachable block (ram,0x10001ec4) */

void FUN_10001ddc(void)

{
  word wVar1;
  undefined1 auStack_40 [28];
  
  if (DAT_100360bc == '\0') {
    DAT_100360bc = '\x01';
    wVar1 = FUN_1002bafa();
    FUN_10002cd0();
    DAT_100360dc = auStack_40 + -(((uint)wVar1 * 0x14 + 7 & 0xfffffffb) >> 2);
    DAT_100360d8 = 0;
  }
  return;
}

