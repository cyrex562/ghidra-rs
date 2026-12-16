
/* WARNING: Unknown calling convention */

f64 exp10(f64 x)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  undefined4 uVar4;
  ulonglong uVar5;
  int iVar6;
  int n;
  undefined4 uVar7;
  ulonglong in_r4;
  longlong lVar8;
  double dVar9;
  f64 x_00;
  f64 fVar10;
  
                    /* Unresolved local var: math.modf.Modf(f64) r1@[???]
                       Unresolved local var: f64 yi@[???]
                       Unresolved local var: f64 yf@[???]
                       Unresolved local var: f64 a1@[???]
                       Unresolved local var: i32 ae@[???]
                       Unresolved local var: math.frexp.Frexp(f64) r2@[???]
                       Unresolved local var: i32 xe@[???]
                       Unresolved local var: f64 x1@[???]
                       Unresolved local var: i64 i@[???] */
  if ((double)x == 0.0) {
    uVar5 = 0x10000;
    goto LAB_0003d524;
  }
  if (NAN((double)x)) {
    uVar5 = 0x10000;
    goto LAB_0003d524;
  }
  if ((double)x == 1.0) {
    uVar5 = 0x10000;
    goto LAB_0003d524;
  }
                    /* Unresolved local var: u64 remove_sign@[???] */
  in_r4 = (ulonglong)x & 0xffffffff;
  if (in_r4 == 0 && ((uint)((ulonglong)x >> 0x20) & 0x7fffffff) == 0x7ff00000) {
    uVar5 = ZEXT48(&DAT_00010370);
    in_r4 = ((ulonglong)((double)x == INFINITY) ^ 1) << 3;
    goto LAB_0003d524;
  }
  if ((double)x == 0.5) {
    uVar5 = 0x10000;
    goto LAB_0003d524;
  }
  if ((double)x == -0.5) {
    uVar5 = 0x10000;
    goto LAB_0003d524;
  }
  x_00 = (f64)ABS((double)x);
  dVar9 = (double)x_00;
  fVar10 = x;
                    /* Unresolved local var: f64 ipart@[???] */
  trunc(x_00);
  uVar5 = (ulonglong)((double)x_00 < 9.223372036854776e+18);
  if (uVar5 == 0 && !NAN((double)x_00)) {
    fVar10 = exp((f64)((double)x * 2.302585092994046));
    uVar5 = (ulonglong)fVar10 >> 0x20;
    in_r4 = (ulonglong)fVar10 & 0xffffffff;
    goto LAB_0003d524;
  }
  uVar4 = 0;
  dVar9 = dVar9 - (double)x_00;
  if (dVar9 != 0.0) {
    if (0.5 < dVar9) {
      dVar9 = dVar9 + -1.0;
      x_00 = (f64)((double)x_00 + 1.0);
    }
    uVar4 = 0;
    exp((f64)(dVar9 * 2.302585092994046));
    uVar5 = uVar5 & 0xffffffff00000000;
  }
  uVar7 = (undefined4)(uVar5 >> 0x20);
  uVar5 = __fixdfdi(x_00);
  iVar6 = (int)(uVar5 >> 0x20);
  lVar8 = CONCAT44(uVar7,(uint)uVar5);
  if (lVar8 == 0 && CONCAT44(uVar4,iVar6) == 0) {
    n = 0;
  }
  else {
    n = ((uint)uVar5 & 1) * 4;
    if (lVar8 != 1 || CONCAT44(uVar4,iVar6) != 0) {
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x1e) | (uint)((uVar5 & 0xffffffff) >> 2)) >>
              0x1f;
      if ((uVar5 & 2) == 0) {
        if ((uVar5 & 0xffffffff) < 4) goto LAB_0003d4d8;
LAB_0003d560:
        bVar2 = false;
        if (iVar6 != 0) goto LAB_0003d570;
LAB_0003d4e4:
        n = (uVar1 & 7) + n;
        if (bVar2) goto LAB_0003d4fc;
      }
      else {
        if (3 < (uVar5 & 0xffffffff)) goto LAB_0003d560;
LAB_0003d4d8:
        bVar2 = true;
        if (iVar6 == 0) goto LAB_0003d4e4;
LAB_0003d570:
        n = (uVar1 & 7) + n;
      }
      bVar2 = iVar6 == 0;
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x1d) | (uint)((uVar5 & 0xffffffff) >> 3)) >>
              0x1f;
      if ((uVar5 & 4) == 0) {
        if ((uVar5 & 0xffffffff) < 8) goto LAB_0003d59c;
LAB_0003d5d0:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d5dc;
LAB_0003d5a4:
        n = n + (uVar1 & 0xe);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (7 < (uVar5 & 0xffffffff)) goto LAB_0003d5d0;
LAB_0003d59c:
        bVar3 = true;
        if (bVar2) goto LAB_0003d5a4;
LAB_0003d5dc:
        n = n + (uVar1 & 0xe);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x1c) | (uint)((uVar5 & 0xffffffff) >> 4)) >>
              0x1f;
      if ((uVar5 & 8) == 0) {
        if ((uVar5 & 0xffffffff) < 0x10) goto LAB_0003d608;
LAB_0003d63c:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d648;
LAB_0003d610:
        n = n + (uVar1 & 0x1b);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0xf < (uVar5 & 0xffffffff)) goto LAB_0003d63c;
LAB_0003d608:
        bVar3 = true;
        if (bVar2) goto LAB_0003d610;
LAB_0003d648:
        n = n + (uVar1 & 0x1b);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x1b) | (uint)((uVar5 & 0xffffffff) >> 5)) >>
              0x1f;
      if ((uVar5 & 0x10) == 0) {
        if ((uVar5 & 0xffffffff) < 0x20) goto LAB_0003d674;
LAB_0003d6b4:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d6c0;
LAB_0003d67c:
        n = n + (uVar1 & 0x36);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0x1f < (uVar5 & 0xffffffff)) goto LAB_0003d6b4;
LAB_0003d674:
        bVar3 = true;
        if (bVar2) goto LAB_0003d67c;
LAB_0003d6c0:
        n = n + (uVar1 & 0x36);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x1a) | (uint)((uVar5 & 0xffffffff) >> 6)) >>
              0x1f;
      if ((uVar5 & 0x20) == 0) {
        if ((uVar5 & 0xffffffff) < 0x40) goto LAB_0003d6ec;
LAB_0003d720:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d72c;
LAB_0003d6f4:
        n = n + (uVar1 & 0x6b);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0x3f < (uVar5 & 0xffffffff)) goto LAB_0003d720;
LAB_0003d6ec:
        bVar3 = true;
        if (bVar2) goto LAB_0003d6f4;
LAB_0003d72c:
        n = n + (uVar1 & 0x6b);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x19) | (uint)((uVar5 & 0xffffffff) >> 7)) >>
              0x1f;
      if ((uVar5 & 0x40) == 0) {
        if ((uVar5 & 0xffffffff) < 0x80) goto LAB_0003d758;
LAB_0003d78c:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d798;
LAB_0003d760:
        n = n + (uVar1 & 0xd5);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0x7f < (uVar5 & 0xffffffff)) goto LAB_0003d78c;
LAB_0003d758:
        bVar3 = true;
        if (bVar2) goto LAB_0003d760;
LAB_0003d798:
        n = n + (uVar1 & 0xd5);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x18) | (uint)(uVar5 >> 8) & 0xffffff) >> 0x1f;
      if ((uVar5 & 0x80) == 0) {
        if ((uVar5 & 0xffffffff) < 0x100) goto LAB_0003d7c4;
LAB_0003d7f8:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d804;
LAB_0003d7cc:
        n = n + (uVar1 & 0x1aa);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0xff < (uVar5 & 0xffffffff)) goto LAB_0003d7f8;
LAB_0003d7c4:
        bVar3 = true;
        if (bVar2) goto LAB_0003d7cc;
LAB_0003d804:
        n = n + (uVar1 & 0x1aa);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x17) | (uint)((uVar5 & 0xffffffff) >> 9)) >>
              0x1f;
      if ((uVar5 & 0x100) == 0) {
        if ((uVar5 & 0xffffffff) < 0x200) goto LAB_0003d830;
LAB_0003d864:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d870;
LAB_0003d838:
        n = n + (uVar1 & 0x353);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0x1ff < (uVar5 & 0xffffffff)) goto LAB_0003d864;
LAB_0003d830:
        bVar3 = true;
        if (bVar2) goto LAB_0003d838;
LAB_0003d870:
        n = n + (uVar1 & 0x353);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x16) | (uint)((uVar5 & 0xffffffff) >> 10)) >>
              0x1f;
      if ((uVar5 & 0x200) == 0) {
        if ((uVar5 & 0xffffffff) < 0x400) goto LAB_0003d89c;
LAB_0003d8d0:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d8dc;
LAB_0003d8a4:
        n = n + (uVar1 & 0x6a5);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0x3ff < (uVar5 & 0xffffffff)) goto LAB_0003d8d0;
LAB_0003d89c:
        bVar3 = true;
        if (bVar2) goto LAB_0003d8a4;
LAB_0003d8dc:
        n = n + (uVar1 & 0x6a5);
      }
      uVar1 = (int)((uint)((uVar5 & 0xffffffff) << 0x15) | (uint)((uVar5 & 0xffffffff) >> 0xb)) >>
              0x1f;
      if ((uVar5 & 0x400) == 0) {
        if ((uVar5 & 0xffffffff) < 0x800) goto LAB_0003d908;
LAB_0003d93c:
        bVar3 = false;
        if (!bVar2) goto LAB_0003d948;
LAB_0003d910:
        n = n + (uVar1 & 0xd4a);
        if (bVar3) goto LAB_0003d4fc;
      }
      else {
        if (0x7ff < (uVar5 & 0xffffffff)) goto LAB_0003d93c;
LAB_0003d908:
        bVar3 = true;
        if (bVar2) goto LAB_0003d910;
LAB_0003d948:
        n = n + (uVar1 & 0xd4a);
      }
      n = n + 0x1a94;
    }
  }
LAB_0003d4fc:
  if ((double)x < 0.0) {
    n = -n;
  }
  fVar10 = ldexp__func_146(fVar10,n);
  uVar5 = (ulonglong)fVar10 >> 0x20;
  in_r4 = (ulonglong)fVar10 & 0xffffffff;
LAB_0003d524:
  return (f64)CONCAT44((int)uVar5,(int)in_r4);
}

