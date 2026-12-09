
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 __cdecl FUN_00402e10(int param_1)

{
  bool bVar1;
  undefined4 in_EAX;
  undefined3 extraout_var;
  int iVar2;
  uint uVar3;
  
  if (DAT_004061fd != '\0') {
    return CONCAT31((int3)((uint)in_EAX >> 8),1);
  }
  if ((param_1 != 0) && (param_1 != 1)) {
                    /* WARNING: Subroutine does not return */
    FUN_004031d0();
  }
  bVar1 = ___scrt_is_ucrt_dll_in_use();
  iVar2 = CONCAT31(extraout_var,bVar1);
  if ((iVar2 == 0) || (param_1 != 0)) {
    DAT_00406200 = 0xffffffff;
    _DAT_00406204 = 0xffffffff;
    _DAT_00406208 = 0xffffffff;
    _DAT_0040620c = 0xffffffff;
    _DAT_00406210 = 0xffffffff;
    _DAT_00406214 = 0xffffffff;
LAB_00402e9d:
    DAT_004061fd = 1;
    return CONCAT31((int3)((uint)iVar2 >> 8),1);
  }
  uVar3 = initialize_onexit_table(&DAT_00406200);
  if (uVar3 == 0) {
    uVar3 = initialize_onexit_table(&DAT_0040620c);
    iVar2 = 0;
    if (uVar3 == 0) goto LAB_00402e9d;
  }
  return uVar3 & 0xffffff00;
}

