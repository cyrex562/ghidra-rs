
undefined8 FUN_140020610(longlong param_1,undefined8 *param_2,int param_3,longlong param_4)

{
  longlong lVar1;
  longlong *plVar2;
  longlong lVar3;
  ulonglong uVar4;
  
  plVar2 = *(longlong **)(param_1 + 8);
  if ((*(uint *)((longlong)plVar2 + 0x2c) & 4) != 0) {
    return 0x30a;
  }
  lVar1 = param_4 + param_3;
  lVar3 = *plVar2;
  if (lVar3 < lVar1) {
    if (plVar2[1] < lVar1) {
      if ((*(uint *)((longlong)plVar2 + 0x2c) & 2) == 0) {
        return 0xd;
      }
      if (0 < (int)plVar2[5]) {
        return 0xd;
      }
      uVar4 = plVar2[2];
      if ((longlong)uVar4 < lVar1) {
        return 0xd;
      }
      if (lVar1 * 2 < (longlong)uVar4) {
        uVar4 = lVar1 * 2;
      }
      lVar3 = FUN_140002de0(plVar2[3],uVar4);
      if (lVar3 == 0) {
        return 0xc0a;
      }
      plVar2[3] = lVar3;
      plVar2[1] = uVar4;
      lVar3 = *plVar2;
    }
    if (param_4 - lVar3 != 0 && lVar3 <= param_4) {
      FUN_1400d1de0((undefined1 (*) [16])(lVar3 + plVar2[3]),0,param_4 - lVar3);
    }
    *plVar2 = lVar1;
  }
  FUN_1400d2d90((undefined8 *)(param_4 + plVar2[3]),param_2,(longlong)param_3);
  return 0;
}

