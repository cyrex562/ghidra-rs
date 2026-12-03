
ulonglong FUN_140010940(void)

{
  undefined1 auVar1 [12];
  float fVar2;
  int iVar3;
  float fVar4;
  ulonglong uVar5;
  undefined1 in_XMM0 [16];
  undefined1 auVar6 [16];
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  
  uVar5 = in_XMM0._0_8_;
  fVar2 = in_XMM0._0_4_;
  if (0x7fffff < (int)fVar2) {
    if ((uint)fVar2 < 0x7f800000) {
      iVar3 = -0x7f;
      uVar5 = 0;
      if (fVar2 != 1.0) goto LAB_1400109a3;
    }
    return uVar5;
  }
  auVar6._4_12_ = in_XMM0._4_12_;
  if ((fVar2 == 0.0) && (!NAN(fVar2))) {
    auVar1._4_8_ = SUB128(ZEXT812(0xbf800000),4);
    auVar1._0_4_ = SUB124(ZEXT812(0xbf800000),0) / (fVar2 * fVar2);
    return auVar1._0_8_;
  }
  if ((int)fVar2 < 0) {
    auVar6._0_4_ = (fVar2 - fVar2) / 0.0;
    return auVar6._0_8_;
  }
  fVar2 = fVar2 * 33554432.0;
  iVar3 = -0x98;
LAB_1400109a3:
  fVar4 = (float)(((int)fVar2 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar7 = fVar4 / (fVar4 + 2.0);
  fVar8 = fVar7 * fVar7;
  fVar9 = fVar8 * fVar8;
  fVar10 = fVar4 * 0.5 * fVar4;
  fVar11 = (float)((uint)(fVar4 - fVar10) & 0xfffff000);
  fVar4 = (fVar10 + fVar9 * (fVar9 * 0.24279079 + 0.40000972) +
                    fVar8 * (fVar9 * 0.28498787 + 0.6666666)) * fVar7 + ((fVar4 - fVar11) - fVar10);
  return (ulonglong)
         (uint)((float)(int)(((int)fVar2 + 0x4afb0dU >> 0x17) + iVar3) +
               fVar11 * 1.4428711 + fVar4 * 1.4428711 + (fVar4 + fVar11) * -0.00017605285);
}

