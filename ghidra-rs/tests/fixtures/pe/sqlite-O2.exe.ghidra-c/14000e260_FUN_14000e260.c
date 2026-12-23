
undefined8 FUN_14000e260(longlong param_1,undefined8 *param_2)

{
  longlong lVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  ulonglong uVar4;
  
  if (param_2 != (undefined8 *)0x0) {
    lVar1 = FUN_1400d1d60((longlong)param_2);
    uVar4 = lVar1 + 1;
    if (param_1 == 0) {
      puVar2 = (undefined8 *)FUN_140002c10(uVar4);
    }
    else {
      puVar2 = FUN_14001cfd0(param_1,uVar4);
    }
    if (puVar2 != (undefined8 *)0x0) {
      uVar3 = FUN_1400d2d90(puVar2,param_2,uVar4);
      return uVar3;
    }
  }
  return 0;
}

