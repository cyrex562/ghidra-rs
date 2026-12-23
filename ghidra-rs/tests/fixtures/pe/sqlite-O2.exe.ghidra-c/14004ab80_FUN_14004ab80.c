
uint FUN_14004ab80(longlong param_1,undefined8 *param_2,longlong param_3,longlong *param_4,
                  uint param_5)

{
  longlong lVar1;
  longlong lVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  int iVar7;
  uint uVar8;
  longlong lVar9;
  
  uVar3 = *(uint *)(param_3 + 0x24);
  uVar8 = uVar3 - (int)param_4;
  if (uVar8 == 0 || (int)uVar3 < (int)param_4) {
    if ((int)param_5 < 1) {
      return 0;
    }
    uVar6 = 0;
    while (*(char *)((longlong)param_2 + uVar6) == '\0') {
      uVar6 = uVar6 + 1;
      if (param_5 == uVar6) {
        return 0;
      }
    }
    lVar9 = *(longlong *)(param_1 + 0x70);
    lVar1 = *(longlong *)(lVar9 + 0x28);
    if (((*(byte *)(lVar9 + 0x34) & 4) == 0) || (*(uint *)(lVar1 + 0x20) < *(uint *)(lVar9 + 0x30)))
    {
      if (*(uint *)(lVar1 + 0x30) != 0) {
        return *(uint *)(lVar1 + 0x30);
      }
      if (*(uint *)(lVar1 + 0xc0) < *(uint *)(lVar1 + 0xb8)) {
        uVar3 = FUN_14002c000(lVar9);
      }
      else {
        uVar3 = FUN_14002c390(lVar9,lVar1,param_3,param_4);
      }
    }
    else {
      if (*(int *)(lVar1 + 0x80) == 0) goto LAB_14004ace3;
      uVar3 = FUN_1400225b0(lVar9);
    }
    if (uVar3 != 0) {
      return uVar3;
    }
LAB_14004ace3:
    FUN_1400d1de0((undefined1 (*) [16])((longlong)param_2 + uVar6),0,(longlong)(int)param_5 - uVar6)
    ;
    return 0;
  }
  if (param_5 - uVar8 != 0 && (int)uVar8 <= (int)param_5) {
    uVar3 = FUN_14004ab80(param_1,(undefined8 *)((ulonglong)uVar8 + (longlong)param_2),param_3,
                          (longlong *)(ulonglong)uVar3,param_5 - uVar8);
    param_4 = (longlong *)((ulonglong)param_4 & 0xffffffff);
    param_5 = uVar8;
    if (uVar3 != 0) {
      return uVar3;
    }
  }
  lVar9 = *(longlong *)(param_3 + 0x10);
  iVar7 = (int)param_4;
  uVar5 = (ulonglong)(int)param_5;
  uVar6 = uVar5;
  iVar4 = FUN_1400d1db0((longlong)param_2,lVar9 + iVar7,uVar5);
  if (iVar4 == 0) {
    return 0;
  }
  lVar1 = *(longlong *)(param_1 + 0x70);
  lVar2 = *(longlong *)(lVar1 + 0x28);
  if (((*(byte *)(lVar1 + 0x34) & 4) == 0) || (*(uint *)(lVar2 + 0x20) < *(uint *)(lVar1 + 0x30))) {
    if (*(uint *)(lVar2 + 0x30) != 0) {
      return *(uint *)(lVar2 + 0x30);
    }
    if (*(uint *)(lVar2 + 0xc0) < *(uint *)(lVar2 + 0xb8)) {
      uVar3 = FUN_14002c000(lVar1);
    }
    else {
      uVar3 = FUN_14002c390(lVar1,lVar2,uVar6,param_4);
    }
  }
  else {
    if (*(int *)(lVar2 + 0x80) == 0) goto LAB_14004acb7;
    uVar3 = FUN_1400225b0(lVar1);
  }
  if (uVar3 != 0) {
    return uVar3;
  }
  lVar9 = *(longlong *)(param_3 + 0x10);
LAB_14004acb7:
  FUN_1400d2ad0(param_2,(undefined8 *)(lVar9 + iVar7),uVar5);
  return 0;
}

