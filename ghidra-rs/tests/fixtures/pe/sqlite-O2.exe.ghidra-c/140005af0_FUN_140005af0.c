
void FUN_140005af0(longlong *param_1,undefined8 *param_2,int param_3)

{
  uint uVar1;
  
  uVar1 = FUN_140005910(param_1,param_3);
  if (0 < (int)uVar1) {
    FUN_1400d2d90((undefined8 *)((ulonglong)*(uint *)(param_1 + 3) + param_1[1]),param_2,
                  (ulonglong)uVar1);
    *(uint *)(param_1 + 3) = (int)param_1[3] + uVar1;
  }
  return;
}

