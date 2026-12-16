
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
    if (bVar1 || bVar2) goto LAB_00043b24;
LAB_0004399c:
    if (!bVar1 && !bVar2) goto LAB_000439a0;
LAB_00043b2c:
    in_r4 = 0;
    if (bVar1 || bVar2) goto LAB_00043b38;
LAB_000439a8:
    uVar12 = uVar5;
    if (!bVar1 && !bVar2) goto LAB_000439ac;
LAB_00043b40:
    bVar1 = (uVar5 == 0 && uVar12 == 0) && in_r4 == 0;
    if ((uVar5 != 0 || uVar12 != 0) || in_r4 != 0) goto LAB_00043b50;
LAB_000439b8:
    if (bVar1) goto LAB_000439bc;
LAB_00043b58:
    bVar1 = false;
    uVar14 = 0;
    in_r6 = uVar5;
  }
  else {
    if (!bVar1 && !bVar2) goto LAB_0004399c;
LAB_00043b24:
    in_r6 = in_r4;
    if (bVar1 || bVar2) goto LAB_00043b2c;
LAB_000439a0:
    if (!bVar1 && !bVar2) goto LAB_000439a8;
LAB_00043b38:
    uVar12 = 0;
    if (bVar1 || bVar2) goto LAB_00043b40;
LAB_000439ac:
    bVar1 = (in_r5 == 0 && uVar12 == 0) && in_r4 == 0;
    uVar5 = in_r5;
    if ((in_r5 == 0 && uVar12 == 0) && in_r4 == 0) goto LAB_000439b8;
LAB_00043b50:
    iVar10 = iVar10 + -0x20;
    if (!bVar1) goto LAB_00043b58;
LAB_000439bc:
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
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043b84;
LAB_00043a04:
    uVar13 = in_r6;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a08;
LAB_00043b8c:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043b94;
LAB_00043a0c:
    uVar11 = uVar12;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00043a10:
      uVar5 = uVar6;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a04;
LAB_00043b84:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043b8c;
LAB_00043a08:
    uVar8 = uVar14;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a0c;
LAB_00043b94:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043a10;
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
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043ba8;
LAB_00043a44:
    uVar14 = uVar13;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a48;
LAB_00043bb0:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043bb8;
LAB_00043a4c:
    uVar6 = uVar11;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00043a50:
      uVar5 = uVar7;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a44;
LAB_00043ba8:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043bb0;
LAB_00043a48:
    uVar12 = uVar8;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a4c;
LAB_00043bb8:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043a50;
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
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043bcc;
LAB_00043a84:
    uVar13 = uVar14;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a88;
LAB_00043bd4:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043bdc;
LAB_00043a8c:
    uVar11 = uVar6;
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) {
LAB_00043a90:
      uVar5 = uVar7;
    }
  }
  else {
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a84;
LAB_00043bcc:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043bd4;
LAB_00043a88:
    uVar8 = uVar12;
    if ((!bVar1 && !bVar2) && (!bVar3 && !bVar4)) goto LAB_00043a8c;
LAB_00043bdc:
    if ((bVar1 || bVar2) || (bVar3 || bVar4)) goto LAB_00043a90;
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
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00043ac4;
LAB_00043bf0:
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_00043bf8;
LAB_00043ac8:
    uVar6 = uVar13;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00043acc;
LAB_00043c00:
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00043ad4;
  }
  else {
    iVar10 = iVar10 + -2;
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_00043bf0;
LAB_00043ac4:
    uVar14 = uVar5;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00043ac8;
LAB_00043bf8:
    if ((!bVar1 || !bVar2) || (!bVar3 || !bVar4)) goto LAB_00043c00;
LAB_00043acc:
    uVar12 = uVar8;
    if ((bVar1 && bVar2) && (bVar3 && bVar4)) goto LAB_00043ad4;
  }
  uVar11 = uVar7;
LAB_00043ad4:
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

