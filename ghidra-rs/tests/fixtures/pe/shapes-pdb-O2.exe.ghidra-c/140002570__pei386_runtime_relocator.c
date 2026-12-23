
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */
/* WARNING: Removing unreachable block (ram,0x0001400025ef) */
/* WARNING: Removing unreachable block (ram,0x000140002602) */
/* WARNING: Removing unreachable block (ram,0x00014000260e) */
/* WARNING: Removing unreachable block (ram,0x00014000261b) */
/* WARNING: Removing unreachable block (ram,0x00014000262a) */
/* WARNING: Removing unreachable block (ram,0x00014000262e) */
/* WARNING: Removing unreachable block (ram,0x000140002633) */
/* WARNING: Removing unreachable block (ram,0x000140002711) */
/* WARNING: Removing unreachable block (ram,0x00014000285a) */
/* WARNING: Removing unreachable block (ram,0x00014000271d) */
/* WARNING: Removing unreachable block (ram,0x00014000272e) */
/* WARNING: Removing unreachable block (ram,0x000140002788) */
/* WARNING: Removing unreachable block (ram,0x00014000279b) */
/* WARNING: Removing unreachable block (ram,0x00014000284a) */
/* WARNING: Removing unreachable block (ram,0x0001400027ad) */
/* WARNING: Removing unreachable block (ram,0x0001400027d4) */
/* WARNING: Removing unreachable block (ram,0x0001400027ca) */
/* WARNING: Removing unreachable block (ram,0x0001400027d9) */
/* WARNING: Removing unreachable block (ram,0x0001400027bc) */
/* WARNING: Removing unreachable block (ram,0x0001400027e6) */
/* WARNING: Removing unreachable block (ram,0x0001400027ea) */
/* WARNING: Removing unreachable block (ram,0x000140002806) */
/* WARNING: Removing unreachable block (ram,0x00014000281a) */
/* WARNING: Removing unreachable block (ram,0x000140002832) */
/* WARNING: Removing unreachable block (ram,0x000140002760) */
/* WARNING: Removing unreachable block (ram,0x00014000263d) */
/* WARNING: Removing unreachable block (ram,0x000140002646) */
/* WARNING: Removing unreachable block (ram,0x000140002660) */
/* WARNING: Removing unreachable block (ram,0x00014000268e) */
/* WARNING: Removing unreachable block (ram,0x000140002698) */
/* WARNING: Removing unreachable block (ram,0x0001400026d0) */
/* WARNING: Removing unreachable block (ram,0x0001400026da) */
/* WARNING: Removing unreachable block (ram,0x0001400026c0) */
/* WARNING: Recovered jumptable eliminated as dead code */

void __cdecl _pei386_runtime_relocator(void)

{
  int iVar1;
  undefined1 auStack_58 [24];
  
  if (DAT_140037114 == '\0') {
    DAT_140037114 = '\x01';
    iVar1 = __mingw_GetSectionCount();
    the_secs = (sSecInfo *)(auStack_58 + -((longlong)iVar1 * 0x28 + 0xfU & 0xfffffffffffffff0));
    maxSections = 0;
  }
  return;
}

