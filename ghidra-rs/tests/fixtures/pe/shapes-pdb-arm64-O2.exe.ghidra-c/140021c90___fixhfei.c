
undefined1 __fixhfei(uchar *param_1,ulong64 param_2,float2 param_3)

{
  uint uVar1;
  uchar *puVar2;
  uchar *extraout_x0;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  byte bVar7;
  int *piVar8;
  longlong lVar9;
  ulonglong uVar10;
  float2 fVar11;
  undefined6 in_register_00005002;
  ulonglong uVar12;
  undefined1 auVar13 [16];
  
  uVar12 = CONCAT62(in_register_00005002,param_3);
  uVar3 = 1;
  if ((param_2 != 0) &&
     (uVar4 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar3 = uVar4 & 0x1ffff, (uVar4 & 0x1fff0) != 0)) {
    uVar3 = 0x10;
  }
  uVar4 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar3 = (uVar4 + uVar3) - 1 & -uVar3;
  uVar4 = uVar3 >> 2 & 0x3fff;
  if (uVar4 < 2) {
    if (uVar4 == 0) goto LAB_140021ee8;
    if (uVar4 == 1) {
      *(int *)param_1 = (int)param_3;
      goto LAB_140021ee8;
    }
  }
  else {
    if (uVar4 == 4) {
      auVar13 = (undefined1  [16])__fixhfti(param_3);
      *(int *)param_1 = auVar13._0_4_;
      *(int *)(param_1 + 0xc) = auVar13._12_4_;
      *(longlong *)(param_1 + 4) = auVar13._4_8_;
      param_1 = auVar13._0_8_;
      goto LAB_140021ee8;
    }
    if (uVar4 == 3) {
      auVar13 = (undefined1  [16])__fixhfti(param_3);
      *(int *)param_1 = auVar13._0_4_;
      *(longlong *)(param_1 + 4) = auVar13._4_8_;
      param_1 = auVar13._0_8_;
      goto LAB_140021ee8;
    }
    if (uVar4 == 2) {
      *(longlong *)param_1 = (longlong)param_3;
      goto LAB_140021ee8;
    }
  }
  uVar4 = (uint)uVar12;
  uVar10 = (ulonglong)uVar3 & 0xffff;
  uVar3 = uVar4 >> 10 & 0x1f;
  if (uVar3 == 0x1f) {
LAB_140021dec:
    iVar6 = 0;
  }
  else if (uVar3 == 0) {
    if (((ushort)param_3 & 0x3ff) == 0) goto LAB_140021dec;
    uVar5 = (uint)LZCOUNT(uVar4 << 0x16);
    uVar3 = uVar4 << (ulonglong)(uVar5 + 1 & 0xf) & 0x3ff;
    if (8 < (uVar5 & 0xf)) {
      uVar3 = 0;
    }
    uVar4 = uVar4 & 0xffff8000 | uVar3 | 0x3800;
    iVar6 = -0xe - uVar5;
  }
  else {
    iVar6 = uVar3 - 0xe;
    uVar4 = uVar4 & 0xffff83ff | 0x3800;
  }
  uVar3 = 0xb;
  if ((longlong)iVar6 == uVar10 * 8) {
    uVar3 = 0xc;
  }
  puVar2 = (uchar *)(ulonglong)uVar3;
  uVar1 = iVar6 - uVar3;
  uVar5 = uVar1 & ((int)uVar1 >> 0x1f ^ 0xffffffffU);
  if (0 < (int)uVar1) {
    fVar11 = ldexp__func_93((float2)uVar4,uVar3);
    uVar12 = (ulonglong)(ushort)fVar11;
    puVar2 = extraout_x0;
  }
  iVar6 = (int)(float2)uVar12 >> 0xb;
  *(int *)param_1 = iVar6 << (ulonglong)(uVar5 & 0x1f);
  if ((int)uVar10 != 4) {
    lVar9 = uVar10 - 4;
    piVar8 = (int *)param_1;
    do {
      piVar8 = piVar8 + 1;
      lVar9 = lVar9 + -4;
      *piVar8 = iVar6;
    } while (lVar9 != 0);
  }
  uVar3 = (int)(float2)uVar12 & 0xfff;
  if ((int)uVar10 == 0) {
    param_1 = (byte *)0x1;
  }
  iVar6 = uVar3 << (ulonglong)(uVar5 & 0x1f);
  bVar7 = (byte)((uint)iVar6 >> 8);
  if ((int)uVar1 < 5) {
    if ((uVar5 >> 2 & 1) == 0) {
      bVar7 = param_1[1] & (byte)(-2 << (ulonglong)(uVar5 + 3 & 7)) | bVar7;
    }
  }
  else {
    param_1[2] = (param_1[2] >> (ulonglong)(uVar5 & 3)) << (ulonglong)(uVar5 & 3) |
                 (byte)(uVar3 >> (ulonglong)(0xc - (uVar5 & 3) & 0x1f));
  }
  *param_1 = (byte)iVar6 | *param_1 & ((byte)(-1 << (ulonglong)(uVar5 & 0x1f)) ^ 0xff);
  param_1[1] = bVar7;
  param_1 = puVar2;
LAB_140021ee8:
  return (char)param_1;
}

