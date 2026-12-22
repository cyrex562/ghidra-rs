
/* WARNING: Removing unreachable block (ram,0x001011c4) */
/* WARNING: Removing unreachable block (ram,0x001011ac) */

longlong FUN_001011ac(int param_1)

{
  int iVar1;
  int iVar2;
  int unaff_i1;
  
  FUN_001011ac();
  if (param_1 == 0) {
    iVar2 = 1;
  }
  else {
    iVar1 = unaff_i1 + 0x30;
    FUN_001011c4();
    iVar2 = -1;
    if (iVar1 == 0) {
      iVar2 = 2;
    }
  }
  return (longlong)iVar2;
}

