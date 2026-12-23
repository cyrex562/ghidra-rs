
/* WARNING: Removing unreachable block (ram,0x00402004) */
/* WARNING: Removing unreachable block (ram,0x00402008) */
/* WARNING: Removing unreachable block (ram,0x00402010) */
/* WARNING: Removing unreachable block (ram,0x00402018) */
/* WARNING: Removing unreachable block (ram,0x00402022) */
/* WARNING: Removing unreachable block (ram,0x00402024) */
/* WARNING: Removing unreachable block (ram,0x0040202a) */
/* WARNING: Removing unreachable block (ram,0x0040202e) */
/* WARNING: Removing unreachable block (ram,0x004020aa) */
/* WARNING: Removing unreachable block (ram,0x004020b0) */
/* WARNING: Removing unreachable block (ram,0x004020b8) */
/* WARNING: Removing unreachable block (ram,0x004020d6) */
/* WARNING: Removing unreachable block (ram,0x004020e6) */
/* WARNING: Removing unreachable block (ram,0x004020fe) */
/* WARNING: Removing unreachable block (ram,0x0040210c) */
/* WARNING: Removing unreachable block (ram,0x0040210e) */
/* WARNING: Removing unreachable block (ram,0x004020ea) */
/* WARNING: Removing unreachable block (ram,0x004020ee) */
/* WARNING: Removing unreachable block (ram,0x004020f8) */
/* WARNING: Removing unreachable block (ram,0x004020fc) */
/* WARNING: Removing unreachable block (ram,0x00402110) */
/* WARNING: Removing unreachable block (ram,0x00402112) */
/* WARNING: Removing unreachable block (ram,0x00402122) */
/* WARNING: Removing unreachable block (ram,0x00402130) */
/* WARNING: Removing unreachable block (ram,0x00402132) */
/* WARNING: Removing unreachable block (ram,0x00402138) */
/* WARNING: Removing unreachable block (ram,0x0040215a) */
/* WARNING: Removing unreachable block (ram,0x00402170) */
/* WARNING: Removing unreachable block (ram,0x0040217c) */
/* WARNING: Removing unreachable block (ram,0x004021d2) */
/* WARNING: Removing unreachable block (ram,0x004021b0) */
/* WARNING: Removing unreachable block (ram,0x004021be) */
/* WARNING: Removing unreachable block (ram,0x004021c6) */
/* WARNING: Removing unreachable block (ram,0x004021d0) */
/* WARNING: Removing unreachable block (ram,0x004021b8) */
/* WARNING: Removing unreachable block (ram,0x004021d4) */
/* WARNING: Removing unreachable block (ram,0x00402276) */
/* WARNING: Removing unreachable block (ram,0x004021de) */
/* WARNING: Removing unreachable block (ram,0x00402214) */
/* WARNING: Removing unreachable block (ram,0x00402220) */
/* WARNING: Removing unreachable block (ram,0x0040222c) */
/* WARNING: Removing unreachable block (ram,0x00402236) */
/* WARNING: Removing unreachable block (ram,0x0040223e) */
/* WARNING: Removing unreachable block (ram,0x0040223a) */
/* WARNING: Removing unreachable block (ram,0x00402240) */
/* WARNING: Removing unreachable block (ram,0x0040225c) */
/* WARNING: Removing unreachable block (ram,0x00402266) */
/* WARNING: Removing unreachable block (ram,0x00402284) */
/* WARNING: Removing unreachable block (ram,0x0040229a) */
/* WARNING: Removing unreachable block (ram,0x00402146) */
/* WARNING: Removing unreachable block (ram,0x00402156) */
/* WARNING: Removing unreachable block (ram,0x0040214a) */
/* WARNING: Removing unreachable block (ram,0x004020c6) */
/* WARNING: Removing unreachable block (ram,0x0040214e) */
/* WARNING: Removing unreachable block (ram,0x00402152) */
/* WARNING: Removing unreachable block (ram,0x004020c8) */
/* WARNING: Removing unreachable block (ram,0x004020d0) */
/* WARNING: Removing unreachable block (ram,0x00402030) */
/* WARNING: Removing unreachable block (ram,0x00402034) */
/* WARNING: Removing unreachable block (ram,0x00402042) */
/* WARNING: Removing unreachable block (ram,0x0040205c) */
/* WARNING: Removing unreachable block (ram,0x00402064) */
/* WARNING: Removing unreachable block (ram,0x00402084) */
/* WARNING: Removing unreachable block (ram,0x0040208a) */
/* WARNING: Removing unreachable block (ram,0x0040207c) */

void FUN_00401f94(void)

{
  word wVar1;
  undefined1 auStack_40 [28];
  
  if (DAT_004370dc == '\0') {
    DAT_004370dc = '\x01';
    wVar1 = FUN_0042bcba();
    FUN_00402e94();
    DAT_0043710c = auStack_40 + -(((uint)wVar1 * 0x14 + 7 & 0xfffffffb) >> 2);
    DAT_00437104 = 0;
  }
  return;
}

