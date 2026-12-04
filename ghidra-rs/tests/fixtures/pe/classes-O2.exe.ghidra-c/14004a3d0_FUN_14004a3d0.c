
void FUN_14004a3d0(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  
  if (*(int *)((longlong)param_2 + 0x24) == -1) {
    lVar1 = *(longlong *)(param_1 + 0x18);
    *(int *)((longlong)param_2 + 0x24) = (int)lVar1;
    *(undefined4 *)(param_2 + 4) = 0;
    uVar2 = 0;
    if (lVar1 == 0) {
      return;
    }
  }
  else {
    uVar2 = (ulonglong)*(uint *)(param_2 + 4);
    if (*(ulonglong *)(param_1 + 0x18) <= uVar2) {
      return;
    }
  }
                    /* WARNING: Could not recover jumptable at 0x00014004a3fc. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))
            (param_2,*(undefined8 *)(*(longlong *)(param_1 + 0x10) + uVar2 * 8),
             *(code **)(*param_2 + 0x18));
  return;
}

