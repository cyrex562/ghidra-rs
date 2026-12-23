
undefined8 FUN_1400a7460(uint param_1,int param_2,undefined8 *param_3,byte *param_4)

{
  byte bVar1;
  byte *pbVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  int iVar5;
  longlong *plVar6;
  
  plVar6 = *(longlong **)*param_3;
  bVar1 = *param_4;
  while (bVar1 == 0x2c) {
    uVar3 = FUN_1400a7460(param_1,param_2,param_3,*(byte **)(param_4 + 0x10));
    if ((int)uVar3 == 0) {
      return 0;
    }
    param_4 = *(byte **)(param_4 + 0x18);
    bVar1 = *param_4;
  }
  if ((*(byte *)(*plVar6 + 0x32) & 0x80) != 0) {
    plVar6 = (longlong *)0x0;
  }
  if (0 < *(int *)((longlong)param_3 + 0x14)) {
    puVar4 = (undefined8 *)param_3[4];
    iVar5 = 0;
    do {
      pbVar2 = (byte *)*puVar4;
      if ((pbVar2[4] & 1) == 0) {
        if (param_2 == 0) goto LAB_1400a74f2;
      }
      else if (*(uint *)(pbVar2 + 0x34) == param_1) {
LAB_1400a74f2:
        uVar3 = FUN_14007cda0(plVar6,pbVar2,param_4,(ulonglong)param_1);
        if (((int)uVar3 != 0) && ((*(byte *)((longlong)puVar4 + 0x12) & 0x80) == 0)) {
          return 1;
        }
      }
      iVar5 = iVar5 + 1;
      puVar4 = puVar4 + 7;
    } while (iVar5 < *(int *)((longlong)param_3 + 0x14));
  }
  return 0;
}

