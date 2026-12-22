
/* WARNING: Removing unreachable block (ram,0x001011ac) */
/* WARNING: Removing unreachable block (ram,0x001011c4) */
/* WARNING: Removing unreachable block (ram,0x00101194) */

longlong FUN_00101194(int param_1)

{
  int iVar1;
  int iVar2;
  int unaff_i1;
  
  FUN_00101194();
  if (param_1 == 0) {
    iVar1 = 0;
  }
  else {
    iVar1 = unaff_i1 + 0x18;
    FUN_001011ac();
    if (iVar1 == 0) {
      iVar1 = 1;
    }
    else {
      iVar2 = unaff_i1 + 0x30;
      FUN_001011c4();
      iVar1 = -1;
      if (iVar2 == 0) {
        iVar1 = 2;
      }
    }
  }
  return (longlong)iVar1;
}

