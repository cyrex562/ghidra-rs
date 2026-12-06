
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_14001b2e0(undefined8 param_1,float param_2,ulonglong param_3,ulonglong param_4)

{
  uint uVar1;
  undefined4 extraout_EAX;
  int iVar2;
  uint uVar3;
  int iVar4;
  float in_XMM0_Da;
  float fVar5;
  float fVar6;
  ulonglong uVar7;
  float fVar8;
  float fVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar13 [16];
  undefined1 auVar12 [16];
  undefined1 auVar14 [16];
  float local_80;
  
  fVar8 = ABS((float)param_3);
  fVar5 = ABS((float)param_4);
  fVar6 = fVar5;
  if (fVar5 <= fVar8) {
    fVar6 = fVar8;
  }
  uVar1 = ~-(uint)NAN(fVar8) & (uint)fVar6 | -(uint)NAN(fVar8) & (uint)fVar5;
  uVar3 = uVar1 >> 0x17;
  if (uVar3 == 0xff) {
    iVar4 = -(uint)(uVar1 < 0x7f800001) + -0x80000000;
    uVar3 = -(uint)(uVar1 < 0x7f800001) + 1;
joined_r0x00014001b39f:
    iVar2 = 0;
    if (1 < uVar3) {
      param_3 = FUN_140018270(param_1,-iVar4);
      param_4 = FUN_140018270(param_1,-iVar4);
      iVar2 = iVar4;
    }
  }
  else {
    if (uVar3 != 0) {
      iVar4 = uVar3 - 0x7f;
      uVar3 = uVar3 + 0x7fffff82;
      goto joined_r0x00014001b39f;
    }
    if (uVar1 != 0) {
      iVar2 = 0x1f;
      if (uVar1 != 0) {
        for (; uVar1 >> iVar2 == 0; iVar2 = iVar2 + -1) {
        }
      }
      iVar4 = iVar2 + -0x95;
      uVar3 = iVar2 + 0x7fffff6c;
      goto joined_r0x00014001b39f;
    }
    iVar2 = 0;
    iVar4 = -0x80000000;
  }
  fVar5 = (float)param_3;
  auVar12._0_4_ = (float)param_4;
  fVar8 = auVar12._0_4_ * auVar12._0_4_ + fVar5 * fVar5;
  uVar7 = FUN_140018270(param_1,-iVar2);
  local_80 = (float)uVar7;
  uVar7 = FUN_140018270(param_1,-iVar2);
  fVar6 = (float)uVar7;
  if ((NAN(local_80)) && (!(!NAN(fVar6) && !NAN(fVar6)))) {
    if (((fVar8 != 0.0) || (NAN(fVar8))) || ((NAN(in_XMM0_Da) && (NAN(param_2))))) {
      auVar10._0_4_ = -(uint)(ABS(in_XMM0_Da) == INFINITY);
      auVar10._4_4_ = -(uint)(ABS(in_XMM0_Da) == INFINITY);
      auVar10._8_4_ = -(uint)(ABS(param_2) == INFINITY);
      auVar10._12_4_ = -(uint)(ABS(param_2) == INFINITY);
      iVar2 = movmskpd(extraout_EAX,auVar10);
      fVar8 = 0.0;
      if (((iVar2 == 0) || (fVar8 = ABS(fVar5), 0x7f7fffff < (uint)fVar8)) ||
         (fVar8 = ABS(auVar12._0_4_), 0x7f7fffff < (uint)fVar8)) {
        if (iVar4 != 0x7fffffff) goto LAB_14001b5b7;
        auVar11._0_4_ = -(uint)(-0x800001 < (int)-ABS(in_XMM0_Da));
        auVar11._4_4_ = -(uint)(-0x800001 < (int)-ABS(in_XMM0_Da));
        auVar11._8_4_ = -(uint)(-0x800001 < (int)-ABS(param_2));
        auVar11._12_4_ = -(uint)(-0x800001 < (int)-ABS(param_2));
        uVar3 = movmskpd(fVar8,auVar11);
        if ((((uVar3 ^ 3) & 1) == 0) || ((byte)((byte)(uVar3 ^ 3) >> 1) == 0)) goto LAB_14001b5b7;
        auVar13._8_4_ = (int)(param_4 >> 0x20);
        auVar13._0_8_ = param_4;
        auVar13._12_4_ = (int)(param_3 >> 0x20);
        auVar12._8_8_ = auVar13._8_8_;
        auVar12._4_4_ = fVar5;
        auVar14._8_8_ = 0;
        auVar14._0_8_ =
             CONCAT44(-(uint)(SUB164(_DAT_14002dd50 & auVar12,4) == 0x7f800000),
                      -(uint)(SUB164(_DAT_14002dd50 & auVar12,0) == 0x7f800000)) &
             0x3f8000003f800000;
        auVar14 = auVar12 & _DAT_14002dd20 | auVar14;
        fVar6 = auVar14._0_4_;
        fVar5 = auVar14._4_4_;
        fVar8 = 0.0;
        local_80 = (in_XMM0_Da * fVar5 + param_2 * fVar6) * 0.0;
        fVar6 = param_2 * fVar5 - in_XMM0_Da * fVar6;
      }
      else {
        fVar6 = (float)((uint)in_XMM0_Da & 0x80000000 |
                       -(uint)(ABS(in_XMM0_Da) == INFINITY) & 0x3f800000);
        fVar9 = (float)((uint)param_2 & 0x80000000 | -(uint)(ABS(param_2) == INFINITY) & 0x3f800000)
        ;
        fVar8 = INFINITY;
        local_80 = (fVar5 * fVar6 - auVar12._0_4_ * fVar9) * INFINITY;
        fVar6 = fVar5 * fVar9 - auVar12._0_4_ * fVar6;
      }
      fVar6 = fVar6 * fVar8;
    }
    else {
      fVar6 = (float)((uint)fVar5 & 0x80000000 | (uint)DAT_14002dd30);
      local_80 = in_XMM0_Da * fVar6;
      fVar6 = param_2 * fVar6;
    }
  }
LAB_14001b5b7:
  return CONCAT44(fVar6,local_80);
}

