
void FUN_140005710(longlong *param_1,undefined8 *param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = *(uint *)(param_1 + 3);
  uVar2 = uVar1 + param_3;
  if (*(uint *)(param_1 + 2) <= uVar2) {
    FUN_140005af0(param_1,param_2,param_3);
    return;
  }
  if (param_3 == 0) {
    return;
  }
  *(uint *)(param_1 + 3) = uVar2;
  FUN_1400d2d90((undefined8 *)((ulonglong)uVar1 + param_1[1]),param_2,(longlong)param_3);
  return;
}

