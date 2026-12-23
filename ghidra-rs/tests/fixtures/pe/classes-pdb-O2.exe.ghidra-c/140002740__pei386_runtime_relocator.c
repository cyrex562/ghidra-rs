
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */
/* WARNING: Removing unreachable block (ram,0x0001400027bf) */
/* WARNING: Removing unreachable block (ram,0x0001400027d2) */
/* WARNING: Removing unreachable block (ram,0x0001400027de) */
/* WARNING: Removing unreachable block (ram,0x0001400027eb) */
/* WARNING: Removing unreachable block (ram,0x0001400027fa) */
/* WARNING: Removing unreachable block (ram,0x0001400027fe) */
/* WARNING: Removing unreachable block (ram,0x000140002803) */
/* WARNING: Removing unreachable block (ram,0x0001400028e1) */
/* WARNING: Removing unreachable block (ram,0x000140002a2a) */
/* WARNING: Removing unreachable block (ram,0x0001400028ed) */
/* WARNING: Removing unreachable block (ram,0x0001400028fe) */
/* WARNING: Removing unreachable block (ram,0x000140002958) */
/* WARNING: Removing unreachable block (ram,0x00014000296b) */
/* WARNING: Removing unreachable block (ram,0x000140002a1a) */
/* WARNING: Removing unreachable block (ram,0x00014000297d) */
/* WARNING: Removing unreachable block (ram,0x0001400029a4) */
/* WARNING: Removing unreachable block (ram,0x00014000299a) */
/* WARNING: Removing unreachable block (ram,0x0001400029a9) */
/* WARNING: Removing unreachable block (ram,0x00014000298c) */
/* WARNING: Removing unreachable block (ram,0x0001400029b6) */
/* WARNING: Removing unreachable block (ram,0x0001400029ba) */
/* WARNING: Removing unreachable block (ram,0x0001400029d6) */
/* WARNING: Removing unreachable block (ram,0x0001400029ea) */
/* WARNING: Removing unreachable block (ram,0x000140002a02) */
/* WARNING: Removing unreachable block (ram,0x000140002930) */
/* WARNING: Removing unreachable block (ram,0x00014000280d) */
/* WARNING: Removing unreachable block (ram,0x000140002816) */
/* WARNING: Removing unreachable block (ram,0x000140002830) */
/* WARNING: Removing unreachable block (ram,0x00014000285e) */
/* WARNING: Removing unreachable block (ram,0x000140002868) */
/* WARNING: Removing unreachable block (ram,0x0001400028a0) */
/* WARNING: Removing unreachable block (ram,0x0001400028aa) */
/* WARNING: Removing unreachable block (ram,0x000140002890) */
/* WARNING: Recovered jumptable eliminated as dead code */

void __cdecl _pei386_runtime_relocator(void)

{
  int iVar1;
  undefined1 auStack_58 [24];
  
  if (DAT_14006f4dc == '\0') {
    DAT_14006f4dc = '\x01';
    iVar1 = __mingw_GetSectionCount();
    the_secs = (sSecInfo *)(auStack_58 + -((longlong)iVar1 * 0x28 + 0xfU & 0xfffffffffffffff0));
    maxSections = 0;
  }
  return;
}

