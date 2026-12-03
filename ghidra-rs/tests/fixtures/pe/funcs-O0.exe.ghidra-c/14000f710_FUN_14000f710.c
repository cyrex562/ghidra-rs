
void FUN_14000f710(void)

{
  undefined1 auVar1 [12];
  int iVar2;
  float fVar3;
  ulonglong uVar4;
  undefined1 extraout_var [12];
  undefined1 auVar5 [16];
  undefined1 auVar6 [16];
  float fVar7;
  float fVar8;
  float fVar9;
  float fVar10;
  float fVar11;
  
  auVar5._0_4_ = (float)FUN_1400265a0();
  auVar5._4_12_ = extraout_var;
  uVar4 = auVar5._0_8_;
  if ((int)auVar5._0_4_ < 0x800000) {
    fVar3 = (float)FUN_1400265a0();
    if (fVar3 == 0.0) {
      auVar1._4_8_ = SUB128(ZEXT812(0xbf800000),4);
      auVar1._0_4_ = SUB124(ZEXT812(0xbf800000),0) / (auVar5._0_4_ * auVar5._0_4_);
      uVar4 = auVar1._0_8_;
      goto LAB_14000f88c;
    }
    if ((int)auVar5._0_4_ < 0) {
      auVar6._0_4_ = (auVar5._0_4_ - auVar5._0_4_) / 0.0;
      auVar6._4_12_ = extraout_var;
      uVar4 = auVar6._0_8_;
      goto LAB_14000f88c;
    }
    auVar5._0_4_ = auVar5._0_4_ * 33554432.0;
    iVar2 = -0x98;
  }
  else {
    if (0x7f7fffff < (uint)auVar5._0_4_) goto LAB_14000f88c;
    iVar2 = -0x7f;
    uVar4 = 0;
    if (auVar5._0_4_ == 1.0) goto LAB_14000f88c;
  }
  fVar3 = (float)(((int)auVar5._0_4_ + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
  fVar7 = fVar3 / (fVar3 + 2.0);
  fVar8 = fVar7 * fVar7;
  fVar9 = fVar8 * fVar8;
  fVar10 = fVar3 * 0.5 * fVar3;
  fVar11 = (float)((uint)(fVar3 - fVar10) & 0xfffff000);
  fVar3 = (fVar10 + fVar9 * (fVar9 * 0.24279079 + 0.40000972) +
                    fVar8 * (fVar9 * 0.28498787 + 0.6666666)) * fVar7 + ((fVar3 - fVar11) - fVar10);
  uVar4 = (ulonglong)
          (uint)((float)(int)(((int)auVar5._0_4_ + 0x4afb0dU >> 0x17) + iVar2) +
                fVar11 * 1.4428711 + fVar3 * 1.4428711 + (fVar3 + fVar11) * -0.00017605285);
LAB_14000f88c:
  FUN_1400258f0(uVar4);
  return;
}

