
undefined8 FUN_14000d110(longlong *param_1)

{
  undefined8 uVar1;
  undefined8 uVar2;
  int iVar3;
  
  iVar3 = (int)*param_1 + *(int *)((longlong)param_1 + 0xc);
  if ((iVar3 == 0 || SCARRY4((int)*param_1,*(int *)((longlong)param_1 + 0xc)) != iVar3 < 0) &&
     (iVar3 = 1, (*(byte *)(param_1 + 1) & 0x10) == 0)) {
    return 0;
  }
  uVar1 = FUN_140032d90(param_1,iVar3,1);
  uVar2 = 7;
  if ((int)uVar1 == 0) {
    FUN_1400d1de0((undefined1 (*) [16])((longlong)*(int *)((longlong)param_1 + 0xc) + param_1[2]),0,
                  (longlong)(int)*param_1);
    uVar2 = 0;
    *(int *)((longlong)param_1 + 0xc) = *(int *)((longlong)param_1 + 0xc) + (int)*param_1;
    *(byte *)((longlong)param_1 + 9) = *(byte *)((longlong)param_1 + 9) & 0xbd;
  }
  return uVar2;
}

