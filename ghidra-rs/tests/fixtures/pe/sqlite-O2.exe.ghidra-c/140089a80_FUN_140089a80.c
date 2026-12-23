
void FUN_140089a80(longlong param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  puVar4 = (undefined8 *)*param_2;
  if (puVar4 == (undefined8 *)0x0) {
    uVar2 = 1;
  }
  else {
    uVar2 = FUN_1400d1d60((longlong)puVar4);
    uVar2 = (uVar2 & 0x3fffffff) + 1;
  }
  uVar6 = (ulonglong)uVar2;
  if ((*(byte *)((longlong)param_2 + 0x12) & 4) != 0) {
    uVar3 = FUN_1400d1d60((longlong)puVar4 + uVar6);
    uVar6 = (ulonglong)(uVar2 + (uVar3 & 0x3fffffff) + 1);
  }
  if (param_3 == (undefined8 *)0x0) {
    uVar5 = 1;
  }
  else {
    uVar2 = FUN_1400d1d60((longlong)param_3);
    uVar5 = (ulonglong)(uVar2 & 0x3fffffff) + 1;
  }
  uVar1 = uVar5 + uVar6;
  if (puVar4 == (undefined8 *)0x0) {
    puVar4 = FUN_14001cfd0(param_1,uVar1);
  }
  else {
    if (puVar4 < *(undefined8 **)(param_1 + 0x1f0)) {
      if (puVar4 < *(undefined8 **)(param_1 + 0x1e0)) {
        if ((*(undefined8 **)(param_1 + 0x1e8) <= puVar4) && (uVar1 <= *(ushort *)(param_1 + 0x1a6))
           ) goto LAB_140089b58;
      }
      else if (uVar1 < 0x81) goto LAB_140089b58;
    }
    puVar4 = FUN_14001d080(param_1,puVar4,uVar1);
  }
  if (puVar4 == (undefined8 *)0x0) {
    return;
  }
LAB_140089b58:
  *param_2 = puVar4;
  FUN_1400d2d90((undefined8 *)(uVar6 + (longlong)puVar4),param_3,uVar5);
  *(byte *)((longlong)param_2 + 0x13) = *(byte *)((longlong)param_2 + 0x13) | 2;
  return;
}

