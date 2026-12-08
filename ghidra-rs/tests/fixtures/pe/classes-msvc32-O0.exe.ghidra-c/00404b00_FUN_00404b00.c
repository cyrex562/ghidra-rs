
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined4 __cdecl FUN_00404b00(int param_1)

{
  bool bVar1;
  undefined4 in_EAX;
  undefined3 extraout_var;
  int iVar2;
  uint uVar3;
  
  if (DAT_004081c1 != '\0') {
    return CONCAT31((int3)((uint)in_EAX >> 8),1);
  }
  if ((param_1 != 0) && (param_1 != 1)) {
                    /* WARNING: Subroutine does not return */
    FUN_00404ec0();
  }
  bVar1 = ___scrt_is_ucrt_dll_in_use();
  iVar2 = CONCAT31(extraout_var,bVar1);
  if ((iVar2 == 0) || (param_1 != 0)) {
    DAT_004081c4 = 0xffffffff;
    _DAT_004081c8 = 0xffffffff;
    _DAT_004081cc = 0xffffffff;
    _DAT_004081d0 = 0xffffffff;
    _DAT_004081d4 = 0xffffffff;
    _DAT_004081d8 = 0xffffffff;
LAB_00404b8d:
    DAT_004081c1 = 1;
    return CONCAT31((int3)((uint)iVar2 >> 8),1);
  }
  uVar3 = initialize_onexit_table(&DAT_004081c4);
  if (uVar3 == 0) {
    uVar3 = initialize_onexit_table(&DAT_004081d0);
    iVar2 = 0;
    if (uVar3 == 0) goto LAB_00404b8d;
  }
  return uVar3 & 0xffffff00;
}

