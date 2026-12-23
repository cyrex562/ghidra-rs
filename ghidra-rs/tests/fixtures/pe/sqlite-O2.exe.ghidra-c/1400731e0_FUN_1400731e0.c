
void FUN_1400731e0(longlong *param_1)

{
  undefined8 *puVar1;
  longlong lVar2;
  undefined8 *puVar3;
  ulonglong uVar4;
  
  puVar1 = (undefined8 *)param_1[0x2b];
  if ((puVar1 != (undefined8 *)0x0) && (lVar2 = param_1[0x27], lVar2 != 0)) {
    uVar4 = (ulonglong)(int)param_1[0x2c];
    puVar3 = FUN_14001cfd0(*param_1,uVar4 + 1);
    if (puVar3 != (undefined8 *)0x0) {
      FUN_1400d2d90(puVar3,puVar1,uVar4);
      *(undefined1 *)((longlong)puVar3 + uVar4) = 0;
    }
    FUN_140054ab0(param_1,lVar2,puVar3);
  }
  param_1[0x2b] = 0;
  *(undefined4 *)(param_1 + 0x2c) = 0;
  return;
}

