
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
    if (bVar1 || bVar2) goto LAB_000440c4;
LAB_00043f3c:
    if (!bVar1 && !bVar2) goto LAB_00043f40;
LAB_000440cc:
    in_r4 = 0;
    if (bVar1 || bVar2) goto LAB_000440d8;
LAB_00043f48:
    uVar12 = uVar5;
    if (!bVar1 && !bVar2) goto LAB_00043f4c;
LAB_000440e0:
    bVar1 = (uVar5 == 0 && uVar12 == 0) && in_r4 == 0;
    if ((uVar5 != 0 || uVar12 != 0) || in_r4 != 0) goto LAB_000440f0;
LAB_00043f58:
    if (bVar1) goto LAB_00043f5c;
LAB_000440f8:
    bVar1 = false;
    uVar14 = 0;
    in_r6 = uVar5;
  }
  else {
    if (!bVar1 && !bVar2) goto LAB_00043f3c;
LAB_000440c4:
    in_r6 = in_r4;
    if (bVar1 || bVar2) goto LAB_000440cc;
LAB_00043f40:
    if (!bVar1 && !bVar2) goto LAB_00043f48;
LAB_000440d8:
    uVar12 = 0;
    if (bVar1 || bVar2) goto LAB_000440e0;
LAB_00043f4c:
    bVar1 = (in_r5 == 0 && uVar12 == 0) && in_r4 == 0;
    uVar5 = in_r5;
    if ((in_r5 == 0 && uVar12 == 0) && in_r4 == 0) goto LAB_00043f58;
LAB_000440f0:
    iVar10 = iVar10 + -0x20;
    if (!bVar1) goto LAB_000440f8;
LAB_00043f5c:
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
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044124;
LAB_00043fa4:
    uVar13 = in_r6;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043fa8;
LAB_0004412c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044134;
LAB_00043fac:
    uVar11 = uVar12;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00043fb0:
      uVar5 = uVar6;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043fa4;
LAB_00044124:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_0004412c;
LAB_00043fa8:
    uVar8 = uVar14;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043fac;
LAB_00044134:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043fb0;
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
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044148;
LAB_00043fe4:
    uVar14 = uVar13;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043fe8;
LAB_00044150:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044158;
LAB_00043fec:
    uVar6 = uVar11;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00043ff0:
      uVar5 = uVar7;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043fe4;
LAB_00044148:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044150;
LAB_00043fe8:
    uVar12 = uVar8;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043fec;
LAB_00044158:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043ff0;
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
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_0004416c;
LAB_00044024:
    uVar13 = uVar14;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00044028;
LAB_00044174:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_0004417c;
LAB_0004402c:
    uVar11 = uVar6;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00044030:
      uVar5 = uVar7;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00044024;
LAB_0004416c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044174;
LAB_00044028:
    uVar8 = uVar12;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_0004402c;
LAB_0004417c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00044030;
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
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00044064;
LAB_00044190:
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_00044198;
LAB_00044068:
    uVar6 = uVar13;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_0004406c;
LAB_000441a0:
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00044074;
  }
  else {
    iVar10 = iVar10 + -2;
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_00044190;
LAB_00044064:
    uVar14 = uVar5;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00044068;
LAB_00044198:
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_000441a0;
LAB_0004406c:
    uVar12 = uVar8;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00044074;
  }
  uVar11 = uVar7;
LAB_00044074:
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

