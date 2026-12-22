
/* WARNING: Removing unreachable block (ram,0x0023b064) */
/* WARNING: Removing unreachable block (ram,0x0023b080) */

longlong classify(uint param_1)

{
  int iVar1;
  
  iVar1 = -1;
  if (param_1 < 7) {
    iVar1 = param_1 * 0xb + 10;
  }
  return (longlong)iVar1;
}

