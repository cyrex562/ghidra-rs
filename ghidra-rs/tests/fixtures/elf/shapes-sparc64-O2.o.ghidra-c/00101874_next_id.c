
/* WARNING: Removing unreachable block (ram,0x00101874) */
/* WARNING: Removing unreachable block (ram,0x001018a4) */
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

longlong next_id(void)

{
  int iVar1;
  
  iVar1 = *next_id;
  *next_id = iVar1 + 1;
  return (longlong)(iVar1 + 1);
}

