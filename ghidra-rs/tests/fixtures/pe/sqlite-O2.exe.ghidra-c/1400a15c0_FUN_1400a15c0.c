
int FUN_1400a15c0(undefined8 *param_1,char *param_2,ushort param_3)

{
  longlong lVar1;
  undefined1 auVar2 [16];
  int iVar3;
  uint uVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  short sVar7;
  longlong *plVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  bool bVar11;
  
  iVar3 = *(int *)((longlong)param_1 + 0x14);
  if (*(int *)(param_1 + 3) <= iVar3) {
    puVar6 = (undefined8 *)param_1[4];
    lVar1 = **(longlong **)*param_1;
    puVar5 = FUN_14001cfd0(lVar1,(longlong)*(int *)(param_1 + 3) * 0x70);
    param_1[4] = puVar5;
    if (puVar5 == (undefined8 *)0x0) {
      if ((param_2 != (char *)0x0) && ((param_3 & 1) != 0)) {
        FUN_14004fd70(lVar1,param_2);
      }
      param_1[4] = puVar6;
      return 0;
    }
    FUN_1400d2d90(puVar5,puVar6,(longlong)*(int *)((longlong)param_1 + 0x14) * 0x38);
    if ((puVar6 == param_1 + 5) || (puVar6 == (undefined8 *)0x0)) {
LAB_1400a16c3:
      uVar9 = param_1[4];
      if (lVar1 != 0) goto LAB_1400a16cc;
LAB_1400a16f0:
      uVar4 = (*DAT_14011ca60)();
    }
    else {
      if (lVar1 == 0) {
LAB_1400a1697:
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(puVar6);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar6);
        goto LAB_1400a16c3;
      }
      if (*(longlong *)(lVar1 + 0x300) == 0) {
        if (*(undefined8 **)(lVar1 + 0x1f0) <= puVar6) goto LAB_1400a1697;
        if (puVar6 < *(undefined8 **)(lVar1 + 0x1e0)) {
          if (puVar6 < *(undefined8 **)(lVar1 + 0x1e8)) goto LAB_1400a1697;
          *puVar6 = *(undefined8 *)(lVar1 + 0x1c8);
          *(undefined8 **)(lVar1 + 0x1c8) = puVar6;
          uVar9 = param_1[4];
        }
        else {
          *puVar6 = *(undefined8 *)(lVar1 + 0x1d8);
          *(undefined8 **)(lVar1 + 0x1d8) = puVar6;
          uVar9 = param_1[4];
        }
      }
      else {
        FUN_14001cf80(lVar1,(ulonglong)puVar6);
        uVar9 = param_1[4];
      }
LAB_1400a16cc:
      if (*(ulonglong *)(lVar1 + 0x1f0) <= uVar9) goto LAB_1400a16f0;
      uVar4 = 0x80;
      if (uVar9 < *(ulonglong *)(lVar1 + 0x1e0)) {
        if (uVar9 < *(ulonglong *)(lVar1 + 0x1e8)) goto LAB_1400a16f0;
        uVar4 = (uint)*(ushort *)(lVar1 + 0x1a6);
      }
    }
    auVar2._8_8_ = 0;
    auVar2._0_8_ = (ulonglong)(longlong)(int)uVar4 >> 3;
    *(int *)(param_1 + 3) = SUB164(auVar2 * ZEXT816(0x2492492492492493),8);
    iVar3 = *(int *)((longlong)param_1 + 0x14);
  }
  *(int *)((longlong)param_1 + 0x14) = iVar3 + 1;
  puVar6 = (undefined8 *)((longlong)iVar3 * 0x38 + param_1[4]);
  if (param_2 == (char *)0x0) {
    *(undefined2 *)(puVar6 + 2) = 1;
    goto LAB_1400a1768;
  }
  sVar7 = 1;
  if ((param_2[6] & 4U) != 0) {
    uVar4 = *(uint *)(param_2 + 0x2c);
    uVar9 = (ulonglong)(int)uVar4;
    if (uVar9 < 8) {
      sVar7 = -0x10e;
      if (uVar4 < 2) goto LAB_1400a1803;
      sVar7 = 0x28;
      do {
        sVar7 = sVar7 + -10;
        bVar11 = uVar9 < 4;
        uVar9 = uVar9 * 2;
      } while (bVar11);
    }
    else {
      sVar7 = 0x28;
      if (0xff < uVar4) {
        sVar7 = 0x28;
        uVar10 = uVar9;
        do {
          sVar7 = sVar7 + 0x28;
          uVar9 = uVar10 >> 4;
          bVar11 = 0xfff < uVar10;
          uVar10 = uVar9;
        } while (bVar11);
      }
      if (0xf < uVar9) {
        uVar10 = uVar9;
        do {
          sVar7 = sVar7 + 10;
          uVar9 = uVar10 >> 1;
          bVar11 = 0x1f < uVar10;
          uVar10 = uVar9;
        } while (bVar11);
      }
    }
    sVar7 = sVar7 + *(short *)(&DAT_1400ff670 + (ulonglong)((uint)uVar9 & 7) * 2) + -0x118;
  }
LAB_1400a1803:
  *(short *)(puVar6 + 2) = sVar7;
  do {
    if ((*(uint *)(param_2 + 4) & 0x41000) == 0) goto LAB_1400a176a;
    if ((*(uint *)(param_2 + 4) & 0x40000) == 0) {
      plVar8 = (longlong *)(param_2 + 0x10);
    }
    else {
      plVar8 = (longlong *)(*(longlong *)(param_2 + 0x20) + 8);
    }
    param_2 = (char *)*plVar8;
  } while (param_2 != (char *)0x0);
LAB_1400a1768:
  param_2 = (char *)0x0;
LAB_1400a176a:
  *puVar6 = param_2;
  *(ushort *)((longlong)puVar6 + 0x12) = param_3;
  puVar6[1] = param_1;
  *(undefined8 *)((longlong)puVar6 + 0x14) = 0;
  *(undefined8 *)((longlong)puVar6 + 0x1c) = 0;
  *(undefined8 *)((longlong)puVar6 + 0x24) = 0;
  *(undefined8 *)((longlong)puVar6 + 0x2c) = 0;
  *(undefined4 *)((longlong)puVar6 + 0x34) = 0;
  return iVar3;
}

