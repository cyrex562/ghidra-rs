
void FUN_140001bb0(longlong param_1,ulonglong *param_2)

{
  int *piVar1;
  
  if (param_2 == (ulonglong *)0x0) {
    return;
  }
  if ((param_1 == 0) || (*(longlong *)(param_1 + 0x300) == 0)) {
    piVar1 = (int *)((longlong)param_2 + 0x2c);
    *piVar1 = *piVar1 + -1;
    if (*piVar1 != 0) {
      return;
    }
  }
  FUN_140054e50(param_1,param_2);
  return;
}

