
/* WARNING: Removing unreachable block (ram,0x0023b018) */
/* WARNING: Removing unreachable block (ram,0x0023b04c) */

longlong fact(uint param_1)

{
  bool bVar1;
  int iVar2;
  
  if ((int)param_1 < 2) {
    iVar2 = 1;
  }
  else {
    iVar2 = 1;
    do {
      iVar2 = param_1 * iVar2;
      bVar1 = 2 < param_1;
      param_1 = param_1 - 1;
    } while (bVar1);
  }
  return (longlong)iVar2;
}

