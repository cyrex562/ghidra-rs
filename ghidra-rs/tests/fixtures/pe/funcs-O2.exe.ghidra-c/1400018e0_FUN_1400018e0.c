
undefined8 FUN_1400018e0(int *param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 uVar2;
  int *local_28;
  undefined8 local_20;
  
  uVar2 = 1;
  if ((*(byte *)(param_1 + 1) & 2) == 0) {
    local_28 = param_1;
    local_20 = param_3;
    iVar1 = _seh_filter_exe(*param_1,&local_28);
    if (iVar1 != 0) {
      if (iVar1 != -1) {
                    /* WARNING: Subroutine does not return */
        _exit(*param_1);
      }
      uVar2 = 0;
    }
  }
  return uVar2;
}

