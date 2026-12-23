
void FUN_180021a80(uint param_1,byte *param_2,ulonglong param_3)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  byte bVar5;
  int iVar6;
  byte *pbVar7;
  longlong lVar8;
  ulonglong uVar9;
  float2 fVar10;
  undefined1 auVar11 [16];
  
  fVar10 = (float2)param_1;
  uVar2 = 1;
  if ((param_3 != 0) &&
     (uVar3 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_3 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar2 = uVar3 & 0x1ffff, (uVar3 & 0x1fff0) != 0)) {
    uVar2 = 0x10;
  }
  uVar3 = (uint)param_3 >> 3 & 0x1fff;
  if ((param_3 & 7) != 0) {
    uVar3 = uVar3 + 1;
  }
  uVar2 = (uVar3 + uVar2) - 1 & -uVar2;
  uVar3 = uVar2 >> 2 & 0x3fff;
  if (uVar3 < 2) {
    if (uVar3 == 0) {
      return;
    }
    if (uVar3 == 1) {
      *(int *)param_2 = (int)fVar10;
      return;
    }
  }
  else {
    if (uVar3 == 4) {
      auVar11 = FUN_180021ce8(param_1);
      *(int *)param_2 = auVar11._0_4_;
      *(int *)(param_2 + 0xc) = auVar11._12_4_;
      *(longlong *)(param_2 + 4) = auVar11._4_8_;
      return;
    }
    if (uVar3 == 3) {
      auVar11 = FUN_180021ce8(param_1);
      *(int *)param_2 = auVar11._0_4_;
      *(longlong *)(param_2 + 4) = auVar11._4_8_;
      return;
    }
    if (uVar3 == 2) {
      *(longlong *)param_2 = (longlong)fVar10;
      return;
    }
  }
  uVar9 = (ulonglong)uVar2 & 0xffff;
  uVar2 = param_1 >> 10 & 0x1f;
  if (uVar2 != 0x1f) {
    if (uVar2 != 0) {
      iVar4 = uVar2 - 0xe;
      param_1 = param_1 & 0xffff83ff | 0x3800;
      goto LAB_180021bf0;
    }
    if ((param_1 & 0x3ff) != 0) {
      uVar3 = (uint)LZCOUNT(param_1 << 0x16);
      uVar2 = param_1 << (ulonglong)(uVar3 + 1 & 0xf) & 0x3ff;
      if (8 < (uVar3 & 0xf)) {
        uVar2 = 0;
      }
      param_1 = param_1 & 0xffff8000 | uVar2 | 0x3800;
      iVar4 = -0xe - uVar3;
      goto LAB_180021bf0;
    }
  }
  iVar4 = 0;
LAB_180021bf0:
  iVar6 = 0xb;
  if ((longlong)iVar4 == uVar9 * 8) {
    iVar6 = 0xc;
  }
  uVar3 = iVar4 - iVar6;
  uVar2 = uVar3 & ((int)uVar3 >> 0x1f ^ 0xffffffffU);
  if (0 < (int)uVar3) {
    fVar10 = (float2)FUN_180016edc(param_1,iVar6);
  }
  iVar4 = (int)fVar10 >> 0xb;
  *(int *)param_2 = iVar4 << (ulonglong)(uVar2 & 0x1f);
  if ((int)uVar9 != 4) {
    lVar8 = uVar9 - 4;
    pbVar7 = param_2;
    do {
      pbVar7 = pbVar7 + 4;
      lVar8 = lVar8 + -4;
      *(int *)pbVar7 = iVar4;
    } while (lVar8 != 0);
  }
  uVar1 = (int)fVar10 & 0xfff;
  if ((int)uVar9 == 0) {
    param_2 = (byte *)0x1;
  }
  iVar4 = uVar1 << (ulonglong)(uVar2 & 0x1f);
  bVar5 = (byte)((uint)iVar4 >> 8);
  if ((int)uVar3 < 5) {
    if ((uVar2 >> 2 & 1) == 0) {
      bVar5 = param_2[1] & (byte)(-2 << (ulonglong)(uVar2 + 3 & 7)) | bVar5;
    }
  }
  else {
    param_2[2] = (param_2[2] >> (ulonglong)(uVar2 & 3)) << (ulonglong)(uVar2 & 3) |
                 (byte)(uVar1 >> (ulonglong)(0xc - (uVar2 & 3) & 0x1f));
  }
  *param_2 = (byte)iVar4 | *param_2 & ((byte)(-1 << (ulonglong)(uVar2 & 0x1f)) ^ 0xff);
  param_2[1] = bVar5;
  return;
}

