
void FUN_140005860(longlong *param_1,undefined8 *param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  if (param_2 == (undefined8 *)0x0) {
    uVar3 = 0;
    if (*(uint *)(param_1 + 2) <= *(uint *)(param_1 + 3)) goto LAB_1400058d0;
  }
  else {
    uVar2 = FUN_1400d1d60((longlong)param_2);
    uVar3 = uVar2 & 0x3fffffff;
    uVar1 = *(uint *)(param_1 + 3);
    uVar4 = uVar1 + uVar3;
    if (*(uint *)(param_1 + 2) <= uVar4) {
LAB_1400058d0:
      FUN_140005af0(param_1,param_2,uVar3);
      return;
    }
    if (uVar3 != 0) {
      *(uint *)(param_1 + 3) = uVar4;
      FUN_1400d2d90((undefined8 *)((ulonglong)uVar1 + param_1[1]),param_2,
                    (ulonglong)(uVar2 & 0x3fffffff));
      return;
    }
  }
  return;
}

