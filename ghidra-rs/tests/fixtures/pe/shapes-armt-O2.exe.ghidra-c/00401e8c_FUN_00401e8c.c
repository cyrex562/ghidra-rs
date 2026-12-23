
undefined4 FUN_00401e8c(int *param_1,undefined4 param_2,undefined4 param_3)

{
  int iVar1;
  int *local_18;
  undefined4 local_14;
  
  if (((int)((uint)*(byte *)(param_1 + 1) << 0x1e) < 0) ||
     (local_18 = param_1, local_14 = param_3, iVar1 = seh_filter_exe(*param_1,&local_18), iVar1 == 0
     )) {
    return 1;
  }
  if (iVar1 != -1) {
                    /* WARNING: Subroutine does not return */
    _exit(*param_1);
  }
  return 0;
}

