
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 __cdecl FUN_00402fc0(int param_1)

{
  bool bVar1;
  undefined4 in_EAX;
  undefined3 extraout_var;
  int iVar2;
  uint uVar3;
  
  if (DAT_00405155 != '\0') {
    return CONCAT31((int3)((uint)in_EAX >> 8),1);
  }
  if ((param_1 != 0) && (param_1 != 1)) {
                    /* WARNING: Subroutine does not return */
    FUN_00403390();
  }
  bVar1 = ___scrt_is_ucrt_dll_in_use();
  iVar2 = CONCAT31(extraout_var,bVar1);
  if ((iVar2 == 0) || (param_1 != 0)) {
    DAT_00405158 = 0xffffffff;
    _DAT_0040515c = 0xffffffff;
    _DAT_00405160 = 0xffffffff;
    _DAT_00405164 = 0xffffffff;
    _DAT_00405168 = 0xffffffff;
    _DAT_0040516c = 0xffffffff;
LAB_0040304d:
    DAT_00405155 = 1;
    return CONCAT31((int3)((uint)iVar2 >> 8),1);
  }
  uVar3 = initialize_onexit_table(&DAT_00405158);
  if (uVar3 == 0) {
    uVar3 = initialize_onexit_table(&DAT_00405164);
    iVar2 = 0;
    if (uVar3 == 0) goto LAB_0040304d;
  }
  return uVar3 & 0xffffff00;
}

