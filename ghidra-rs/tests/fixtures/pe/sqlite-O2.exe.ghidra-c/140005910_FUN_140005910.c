
int FUN_140005910(longlong *param_1,int param_2)

{
  longlong lVar1;
  byte bVar2;
  uint uVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  if (*(char *)((longlong)param_1 + 0x1c) != '\0') {
    return 0;
  }
  uVar5 = (ulonglong)*(uint *)((longlong)param_1 + 0x14);
  if (uVar5 == 0) {
    *(undefined1 *)((longlong)param_1 + 0x1c) = 0x12;
    if ((*param_1 != 0) && (lVar1 = *(longlong *)(*param_1 + 0x160), lVar1 != 0)) {
      *(undefined4 *)(lVar1 + 0x18) = 0x12;
      *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + 1;
    }
    return ~*(uint *)(param_1 + 3) + (int)param_1[2];
  }
  bVar2 = *(byte *)((longlong)param_1 + 0x1d);
  if ((bVar2 & 4) == 0) {
    puVar4 = (undefined8 *)0x0;
  }
  else {
    puVar4 = (undefined8 *)param_1[1];
  }
  uVar7 = (longlong)param_2 + (ulonglong)*(uint *)(param_1 + 3) * 2 + 1;
  uVar6 = (longlong)param_2 + (ulonglong)*(uint *)(param_1 + 3) + 1;
  if ((longlong)uVar7 <= (longlong)uVar5) {
    uVar6 = uVar7;
  }
  if ((longlong)uVar5 < (longlong)uVar6) {
    FUN_140005c40(param_1);
    *(undefined1 *)((longlong)param_1 + 0x1c) = 0x12;
    if (*(int *)((longlong)param_1 + 0x14) != 0) {
      FUN_140005c40(param_1);
    }
    if (*param_1 == 0) {
      return 0;
    }
    lVar1 = *(longlong *)(*param_1 + 0x160);
    if (lVar1 == 0) {
      return 0;
    }
    *(undefined4 *)(lVar1 + 0x18) = 0x12;
    *(int *)(lVar1 + 0x30) = *(int *)(lVar1 + 0x30) + 1;
    return 0;
  }
  uVar3 = (uint)uVar6;
  *(uint *)(param_1 + 2) = uVar3;
  lVar1 = *param_1;
  uVar6 = uVar6 & 0xffffffff;
  if (lVar1 == 0) {
    puVar4 = (undefined8 *)FUN_140002de0((longlong)puVar4,uVar6);
LAB_140005a51:
    if (puVar4 == (undefined8 *)0x0) {
      FUN_140005c40(param_1);
      *(undefined1 *)((longlong)param_1 + 0x1c) = 7;
      if (*(int *)((longlong)param_1 + 0x14) == 0) {
        return 0;
      }
      FUN_140005c40(param_1);
      return 0;
    }
    bVar2 = *(byte *)((longlong)param_1 + 0x1d);
  }
  else {
    if (puVar4 == (undefined8 *)0x0) {
      puVar4 = FUN_14001cfd0(lVar1,uVar6);
      goto LAB_140005a51;
    }
    if (*(undefined8 **)(lVar1 + 0x1f0) <= puVar4) {
LAB_140005a47:
      puVar4 = FUN_14001d080(lVar1,puVar4,uVar6);
      goto LAB_140005a51;
    }
    if (puVar4 < *(undefined8 **)(lVar1 + 0x1e0)) {
      if ((puVar4 < *(undefined8 **)(lVar1 + 0x1e8)) || (*(ushort *)(lVar1 + 0x1a6) < uVar3))
      goto LAB_140005a47;
    }
    else if (0x80 < uVar3) goto LAB_140005a47;
  }
  if (((bVar2 & 4) == 0) && ((ulonglong)*(uint *)(param_1 + 3) != 0)) {
    FUN_1400d2d90(puVar4,(undefined8 *)param_1[1],(ulonglong)*(uint *)(param_1 + 3));
  }
  param_1[1] = (longlong)puVar4;
  lVar1 = *param_1;
  if ((lVar1 != 0) && (puVar4 < *(undefined8 **)(lVar1 + 0x1f0))) {
    uVar3 = 0x80;
    if (*(undefined8 **)(lVar1 + 0x1e0) <= puVar4) goto LAB_140005aab;
    if (*(undefined8 **)(lVar1 + 0x1e8) <= puVar4) {
      uVar3 = (uint)*(ushort *)(lVar1 + 0x1a6);
      goto LAB_140005aab;
    }
  }
  uVar3 = (*DAT_14011ca60)(puVar4);
LAB_140005aab:
  *(uint *)(param_1 + 2) = uVar3;
  *(byte *)((longlong)param_1 + 0x1d) = *(byte *)((longlong)param_1 + 0x1d) | 4;
  return param_2;
}

