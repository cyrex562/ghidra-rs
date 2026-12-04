
longlong FUN_14004cd70(longlong param_1,longlong param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  
  if (*(int *)(param_2 + 0x24) == -1) {
    lVar2 = *(longlong *)(param_1 + 0x18);
    *(int *)(param_2 + 0x24) = (int)lVar2;
    *(undefined4 *)(param_2 + 0x20) = 0;
    uVar1 = 0;
    if (lVar2 == 0) {
      return param_1;
    }
  }
  else {
    uVar1 = (ulonglong)*(uint *)(param_2 + 0x20);
    if (*(ulonglong *)(param_1 + 0x18) <= uVar1) {
      return param_1;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x00014004cd96. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  lVar2 = (**(code **)(**(longlong **)(*(longlong *)(param_1 + 0x10) + uVar1 * 8) + 0x18))();
  return lVar2;
}

