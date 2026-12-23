
undefined8 FUN_140044980(undefined8 *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  longlong lVar2;
  ushort uVar3;
  longlong *plVar4;
  undefined8 uVar5;
  
  uVar3 = *(ushort *)((longlong)param_1 + 0x32);
  if ((uVar3 & 2) == 0) {
    if ((uVar3 & 1) == 0) {
      plVar4 = FUN_140051d10((longlong *)param_1[2]);
      param_1[2] = plVar4;
      uVar3 = *(ushort *)((longlong)param_1 + 0x32);
    }
    *(ushort *)((longlong)param_1 + 0x32) = uVar3 | 3;
  }
  puVar1 = (undefined8 *)param_1[2];
  if (puVar1 == (undefined8 *)0x0) {
    uVar5 = 0;
  }
  else {
    *param_2 = *puVar1;
    lVar2 = puVar1[1];
    param_1[2] = lVar2;
    uVar5 = 1;
    if (lVar2 == 0) {
      FUN_140051c20(param_1);
      uVar5 = 1;
    }
  }
  return uVar5;
}

