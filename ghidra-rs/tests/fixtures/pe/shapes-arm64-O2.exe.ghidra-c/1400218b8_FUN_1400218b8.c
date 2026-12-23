
void FUN_1400218b8(float param_1,longlong *param_2,ulonglong param_3)

{
  uint *puVar1;
  float fVar2;
  int iVar3;
  uint uVar4;
  float fVar5;
  bool bVar6;
  uint uVar7;
  int iVar8;
  uint uVar9;
  longlong lVar10;
  longlong lVar11;
  longlong *plVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  undefined1 auVar15 [16];
  
  uVar7 = 1;
  if ((param_3 != 0) &&
     (uVar4 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_3 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar4 & 0x1ffff, (uVar4 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar4 = (uint)param_3 >> 3 & 0x1fff;
  if ((param_3 & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar7 = (uVar4 + uVar7) - 1 & -uVar7;
  uVar4 = uVar7 >> 2;
  uVar13 = (ulonglong)uVar4 & 0x3fff;
  if (uVar13 < 2) {
    if ((uVar4 & 0x3fff) == 0) {
      return;
    }
    if (uVar13 == 1) {
      *(int *)param_2 = (int)param_1;
      return;
    }
  }
  else {
    if (uVar13 == 4) {
      auVar15 = FUN_140021af4((uint)param_1);
      *(int *)param_2 = auVar15._0_4_;
      *(int *)((longlong)param_2 + 0xc) = auVar15._12_4_;
      *(longlong *)((longlong)param_2 + 4) = auVar15._4_8_;
      return;
    }
    if (uVar13 == 3) {
      auVar15 = FUN_140021af4((uint)param_1);
      *(int *)param_2 = auVar15._0_4_;
      *(longlong *)((longlong)param_2 + 4) = auVar15._4_8_;
      return;
    }
    if (uVar13 == 2) {
      *param_2 = (longlong)param_1;
      return;
    }
  }
  uVar14 = (ulonglong)uVar7 & 0xffff;
  uVar7 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar7 == 0xff) {
    iVar8 = 0;
    fVar5 = param_1;
  }
  else {
    uVar9 = (uint)LZCOUNT((int)param_1 << 9);
    uVar4 = (int)param_1 << (ulonglong)(uVar9 + 1 & 0x1f) & 0x7fffff;
    if (0x15 < (uVar9 & 0x1f)) {
      uVar4 = 0;
    }
    bVar6 = ((uint)param_1 & 0x7fffff) != 0;
    fVar2 = param_1;
    if (bVar6) {
      fVar2 = (float)((uint)param_1 & 0x80000000 | uVar4 | 0x3f000000);
    }
    iVar3 = 0;
    if (bVar6) {
      iVar3 = -0x7e - uVar9;
    }
    iVar8 = uVar7 - 0x7e;
    fVar5 = (float)((uint)param_1 & 0x807fffff | 0x3f000000);
    if (uVar7 == 0) {
      iVar8 = iVar3;
      fVar5 = fVar2;
    }
  }
  uVar7 = 0x18;
  if ((longlong)iVar8 == uVar14 * 8) {
    uVar7 = 0x19;
  }
  uVar9 = iVar8 - uVar7;
  uVar4 = uVar9 & ((int)uVar9 >> 0x1f ^ 0xffffffffU);
  if (uVar9 != 0 && (int)uVar7 <= iVar8) {
    auVar15 = FUN_14001572c(ZEXT416((uint)fVar5),uVar7);
    param_1 = auVar15._0_4_;
  }
  lVar10 = (ulonglong)(uVar4 >> 5) * 4;
  iVar8 = (int)param_1 >> 0x18;
  if ((ulonglong)(uVar4 >> 5) != 0) {
    lVar11 = lVar10;
    plVar12 = param_2;
    do {
      lVar11 = lVar11 + -4;
      *(undefined4 *)plVar12 = 0;
      plVar12 = (longlong *)((longlong)plVar12 + 4);
    } while (lVar11 != 0);
  }
  *(int *)((longlong)param_2 + lVar10) = iVar8 << (ulonglong)(uVar4 & 0x1f);
  lVar10 = lVar10 + 4;
  do {
    *(int *)((longlong)param_2 + lVar10) = iVar8;
    lVar10 = lVar10 + 4;
  } while (uVar13 * 4 != lVar10);
  if ((int)uVar14 == 0) {
    param_2 = (longlong *)0x1;
  }
  puVar1 = (uint *)((longlong)param_2 + (ulonglong)(uVar4 >> 3));
  uVar7 = ((int)param_1 & 0x1ffffffU) << (ulonglong)(uVar4 & 7) |
          (uint)(byte)*puVar1 & (-1 << ((ulonglong)uVar4 & 7) ^ 0xffffffffU);
  if ((~uVar4 & 7) != 0) {
    uVar7 = uVar7 | ((uint)*(byte *)((longlong)puVar1 + 3) & -2 << (ulonglong)(uVar4 & 7)) << 0x18;
  }
  *puVar1 = uVar7;
  return;
}

