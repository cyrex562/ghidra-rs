
/* WARNING: Removing unreachable block (ram,0x000101a8) */
/* WARNING: Removing unreachable block (ram,0x000101c0) */
/* WARNING: Removing unreachable block (ram,0x00010190) */

undefined4 FUN_00010190(int param_1)

{
  int iVar1;
  undefined4 uVar2;
  int unaff_i1;
  
  FUN_00010190();
  if (param_1 == 0) {
    return 0;
  }
  iVar1 = unaff_i1 + 0x18;
  FUN_000101a8();
  if (iVar1 == 0) {
    return 1;
  }
  iVar1 = unaff_i1 + 0x30;
  FUN_000101c0();
  uVar2 = 0xffffffff;
  if (iVar1 == 0) {
    uVar2 = 2;
  }
  return uVar2;
}

