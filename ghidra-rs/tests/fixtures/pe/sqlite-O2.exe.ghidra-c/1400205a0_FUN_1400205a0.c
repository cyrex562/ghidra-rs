
undefined8 FUN_1400205a0(longlong param_1,undefined1 (*param_2) [16],int param_3,longlong param_4)

{
  longlong *plVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  
  plVar1 = *(longlong **)(param_1 + 8);
  uVar3 = (ulonglong)param_3;
  if (*plVar1 < (longlong)(param_4 + uVar3)) {
    FUN_1400d1de0(param_2,0,uVar3);
    uVar2 = 0x20a;
    uVar3 = *plVar1 - param_4;
    if (uVar3 != 0 && param_4 <= *plVar1) {
      FUN_1400d2d90((undefined8 *)param_2,(undefined8 *)(param_4 + plVar1[3]),uVar3);
      uVar2 = 0x20a;
    }
  }
  else {
    FUN_1400d2d90((undefined8 *)param_2,(undefined8 *)(param_4 + plVar1[3]),uVar3);
    uVar2 = 0;
  }
  return uVar2;
}

