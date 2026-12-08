
undefined * FUN_140006130(undefined8 param_1,longlong param_2)

{
  int iVar1;
  
  iVar1 = FUN_140004a40(*(undefined4 **)(param_2 + 0x28));
  if (100 < iVar1) {
                    /* WARNING: Subroutine does not return */
    _CxxThrowException((void *)0x0,(ThrowInfo *)0x0);
  }
  iVar1 = FUN_140004a40(*(undefined4 **)(param_2 + 0x28));
  *(int *)(param_2 + 0x24) = -iVar1;
  return &DAT_1400010bd;
}

