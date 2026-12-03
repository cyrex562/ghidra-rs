
/* WARNING: Unknown calling convention */

f16 __logh(f16 a)

{
  u16 uVar1;
  float fVar2;
  float fVar3;
  int iVar4;
  uint in_fpscr;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  
  fVar2 = (float)__aeabi_h2f((u16)a);
                    /* Unresolved local var: f32 ln2_hi@[???]
                       Unresolved local var: f32 ln2_lo@[???]
                       Unresolved local var: f32 Lg1@[???]
                       Unresolved local var: f32 Lg2@[???]
                       Unresolved local var: f32 Lg3@[???]
                       Unresolved local var: f32 Lg4@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: f32 x@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: f32 f@[???]
                       Unresolved local var: f32 s@[???]
                       Unresolved local var: f32 z@[???]
                       Unresolved local var: f32 hfsq@[???]
                       Unresolved local var: f32 w@[???]
                       Unresolved local var: f32 t1@[???]
                       Unresolved local var: f32 R@[???]
                       Unresolved local var: f32 dk@[???] */
  if ((int)fVar2 < 0x800000) {
    fVar3 = (float)__aeabi_h2f((u16)a);
    in_fpscr = in_fpscr & 0xfffffff;
    if (fVar3 == 0.0) {
      fVar3 = -1.0;
      fVar2 = fVar2 * fVar2;
    }
    else {
      if (-1 < (int)fVar2) {
        iVar4 = -0x98;
        fVar2 = fVar2 * DAT_0003d530;
        goto LAB_0003d474;
      }
      fVar3 = fVar2 - fVar2;
      fVar2 = DAT_0003d52c;
    }
    fVar2 = fVar3 / fVar2;
  }
  else {
    if (0xfe < (uint)fVar2 >> 0x17) goto LAB_0003d50c;
    if (fVar2 == 1.0) {
      fVar2 = DAT_0003d52c;
      goto LAB_0003d50c;
    }
    iVar4 = -0x7f;
LAB_0003d474:
    fVar3 = (float)(((int)fVar2 + 0x4afb0dU & 0x7fffff) + 0x3f3504f3) + -1.0;
    fVar5 = fVar3 / (fVar3 + 2.0);
    fVar6 = fVar5 * fVar5;
    fVar8 = fVar3 * fVar3 * 0.5;
    fVar7 = fVar6 * fVar6;
    fVar2 = (float)VectorSignedToFloat(iVar4 + ((int)fVar2 + 0x4afb0dU >> 0x17),
                                       (byte)(in_fpscr >> 0x16) & 3);
    fVar2 = fVar3 + ((fVar5 * (fVar8 + fVar7 * (DAT_0003d538 + fVar7 * DAT_0003d534) +
                                       fVar6 * (DAT_0003d540 + fVar7 * DAT_0003d53c)) +
                     fVar2 * DAT_0003d544) - fVar8) + fVar2 * DAT_0003d548;
  }
LAB_0003d50c:
  uVar1 = __aeabi_f2h((u32)fVar2);
  return (f16)(float)(uint)uVar1;
}

