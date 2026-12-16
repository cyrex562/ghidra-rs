
i32 __clzti2(i128 *a)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  undefined4 in_register_00000018;
  ulonglong uVar5;
  ulonglong in_r4;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  int iVar9;
  ulonglong in_r5;
  ulonglong in_r6;
  int iVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  
  uVar5 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: i128 n@[???]
                       Unresolved local var: u128 y@[???]
                       Unresolved local var: u128 x@[???] */
  bVar1 = in_r4 != 0;
  bVar2 = uVar5 != 0;
  iVar10 = 0x80;
  if (bVar1 || bVar2) {
    iVar10 = 0x40;
    if (bVar1 || bVar2) goto LAB_000453d4;
LAB_0004524c:
    if (!bVar1 && !bVar2) goto LAB_00045250;
LAB_000453dc:
    in_r4 = 0;
    if (bVar1 || bVar2) goto LAB_000453e8;
LAB_00045258:
    uVar12 = uVar5;
    if (!bVar1 && !bVar2) goto LAB_0004525c;
LAB_000453f0:
    bVar1 = (uVar5 == 0 && uVar12 == 0) && in_r4 == 0;
    if ((uVar5 != 0 || uVar12 != 0) || in_r4 != 0) goto LAB_00045400;
LAB_00045268:
    if (bVar1) goto LAB_0004526c;
LAB_00045408:
    bVar1 = false;
    uVar14 = 0;
    in_r6 = uVar5;
  }
  else {
    if (!bVar1 && !bVar2) goto LAB_0004524c;
LAB_000453d4:
    in_r6 = in_r4;
    if (bVar1 || bVar2) goto LAB_000453dc;
LAB_00045250:
    if (!bVar1 && !bVar2) goto LAB_00045258;
LAB_000453e8:
    uVar12 = 0;
    if (bVar1 || bVar2) goto LAB_000453f0;
LAB_0004525c:
    bVar1 = (in_r5 == 0 && uVar12 == 0) && in_r4 == 0;
    uVar5 = in_r5;
    if ((in_r5 == 0 && uVar12 == 0) && in_r4 == 0) goto LAB_00045268;
LAB_00045400:
    iVar10 = iVar10 + -0x20;
    if (!bVar1) goto LAB_00045408;
LAB_0004526c:
    bVar1 = true;
    uVar14 = uVar12;
    uVar12 = in_r4;
  }
  if (!bVar1) {
    uVar5 = in_r4;
  }
  uVar8 = (uVar14 & 0xffffffff) >> 0x10;
  uVar6 = (uVar12 & 0xffff) << 0x10 | (uVar5 & 0xffffffff) >> 0x10;
  uVar11 = (uVar14 & 0xffff) << 0x10 | (uVar12 & 0xffffffff) >> 0x10;
  uVar13 = (uVar5 & 0xffff) << 0x10 | (in_r6 & 0xffffffff) >> 0x10;
  bVar1 = uVar13 != 0;
  bVar2 = uVar11 != 0;
  bVar3 = uVar6 != 0;
  bVar4 = uVar8 != 0;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    iVar10 = iVar10 + -0x10;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045434;
LAB_000452b4:
    uVar13 = in_r6;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_000452b8;
LAB_0004543c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045444;
LAB_000452bc:
    uVar11 = uVar12;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_000452c0:
      uVar5 = uVar6;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_000452b4;
LAB_00045434:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_0004543c;
LAB_000452b8:
    uVar8 = uVar14;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_000452bc;
LAB_00045444:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_000452c0;
  }
  uVar12 = (uVar8 & 0xffffffff) >> 8;
  uVar7 = (uVar11 & 0xff) << 0x18 | (uVar5 & 0xffffffff) >> 8;
  uVar6 = (uVar8 & 0xff) << 0x18 | (uVar11 & 0xffffffff) >> 8;
  uVar14 = (uVar5 & 0xff) << 0x18 | (uVar13 & 0xffffffff) >> 8;
  bVar1 = uVar14 != 0;
  bVar2 = uVar6 != 0;
  bVar3 = uVar7 != 0;
  bVar4 = uVar12 != 0;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    iVar10 = iVar10 + -8;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045458;
LAB_000452f4:
    uVar14 = uVar13;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_000452f8;
LAB_00045460:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045468;
LAB_000452fc:
    uVar6 = uVar11;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00045300:
      uVar5 = uVar7;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_000452f4;
LAB_00045458:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045460;
LAB_000452f8:
    uVar12 = uVar8;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_000452fc;
LAB_00045468:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045300;
  }
  uVar8 = (uVar12 & 0xffffffff) >> 4;
  uVar7 = (uVar6 & 0xf) << 0x1c | (uVar5 & 0xffffffff) >> 4;
  uVar11 = (uVar12 & 0xf) << 0x1c | (uVar6 & 0xffffffff) >> 4;
  uVar13 = (uVar5 & 0xf) << 0x1c | (uVar14 & 0xffffffff) >> 4;
  bVar1 = uVar13 != 0;
  bVar2 = uVar11 != 0;
  bVar3 = uVar7 != 0;
  bVar4 = uVar8 != 0;
  if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
    iVar10 = iVar10 + -4;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_0004547c;
LAB_00045334:
    uVar13 = uVar14;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00045338;
LAB_00045484:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_0004548c;
LAB_0004533c:
    uVar11 = uVar6;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00045340:
      uVar5 = uVar7;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00045334;
LAB_0004547c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045484;
LAB_00045338:
    uVar8 = uVar12;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_0004533c;
LAB_0004548c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00045340;
  }
  uVar12 = (uVar8 & 0xffffffff) >> 2;
  uVar14 = (uVar11 & 3) << 0x1e | (uVar5 & 0xffffffff) >> 2;
  uVar7 = (uVar8 & 3) << 0x1e | (uVar11 & 0xffffffff) >> 2;
  uVar6 = (uVar5 & 3) << 0x1e | (uVar13 & 0xffffffff) >> 2;
  bVar1 = uVar6 == 0;
  bVar2 = uVar7 == 0;
  bVar3 = uVar14 == 0;
  bVar4 = uVar12 == 0;
  if ((bVar1 && bVar2) && (bVar3 && bVar4)) {
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00045374;
LAB_000454a0:
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_000454a8;
LAB_00045378:
    uVar6 = uVar13;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_0004537c;
LAB_000454b0:
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00045384;
  }
  else {
    iVar10 = iVar10 + -2;
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_000454a0;
LAB_00045374:
    uVar14 = uVar5;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00045378;
LAB_000454a8:
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_000454b0;
LAB_0004537c:
    uVar12 = uVar8;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00045384;
  }
  uVar11 = uVar7;
LAB_00045384:
  uVar5 = (uVar11 & 0xffffffff) >> 1;
  uVar8 = (uVar14 & 1) << 0x1f | (uVar6 & 0xffffffff) >> 1;
  uVar14 = ((uVar14 | uVar12) & 0xffffffff) >> 1;
  iVar9 = (int)uVar8;
  if ((uVar8 == 0 && ((uVar12 & 1) == 0 && uVar5 == 0)) && ((uVar11 & 1) == 0 && uVar14 == 0)) {
    iVar9 = (int)uVar6;
  }
  return (iVar10 + (((uVar8 == 0 && ((uVar12 & 1) == 0 && uVar5 == 0)) &&
                    ((uVar11 & 1) == 0 && uVar14 == 0)) - 1)) - iVar9;
}

