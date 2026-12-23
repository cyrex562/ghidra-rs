
void FUN_14007a1f0(longlong param_1,uint param_2)

{
  longlong *plVar1;
  
  plVar1 = *(longlong **)(param_1 + 0x18);
  if (*(int *)((longlong)plVar1 + 0x44) + (int)plVar1[9] < 0) {
    FUN_14007fcb0(plVar1,param_1,~param_2);
    return;
  }
  *(undefined4 *)(plVar1[10] + (longlong)(int)~param_2 * 4) = *(undefined4 *)(param_1 + 0x98);
  return;
}

