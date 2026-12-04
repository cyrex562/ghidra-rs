
ulonglong FUN_14004cd10(longlong param_1,longlong param_2)

{
  longlong *plVar1;
  longlong lVar2;
  byte bVar3;
  ulonglong uVar4;
  
  if (*(int *)(param_2 + 0x24) == -1) {
    lVar2 = *(longlong *)(param_1 + 0x18);
    *(int *)(param_2 + 0x24) = (int)lVar2;
    *(undefined4 *)(param_2 + 0x20) = 0;
    uVar4 = 0;
    if (lVar2 == 0) {
      return 0;
    }
  }
  else {
    uVar4 = (ulonglong)*(uint *)(param_2 + 0x20);
    if (*(ulonglong *)(param_1 + 0x18) <= uVar4) {
      return 0;
    }
  }
  plVar1 = *(longlong **)(*(longlong *)(param_1 + 0x10) + uVar4 * 8);
  bVar3 = *(byte *)((longlong)plVar1 + 10) >> 2 & 3;
  if (bVar3 == 2) {
                    /* WARNING: Could not recover jumptable at 0x00014004cd43. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar4 = (**(code **)(*plVar1 + 0x10))();
    return uVar4;
  }
  return (ulonglong)(bVar3 == 0);
}

