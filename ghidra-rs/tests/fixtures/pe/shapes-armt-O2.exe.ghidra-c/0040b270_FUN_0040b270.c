
void FUN_0040b270(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6)

{
  ushort uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  int iVar23;
  uint uVar24;
  uint uVar25;
  bool bVar26;
  bool bVar27;
  bool bVar28;
  uint local_68;
  uint uStack_64;
  uint uStack_60;
  uint local_5c;
  uint local_58;
  uint uStack_54;
  uint uStack_50;
  uint local_4c;
  uint auStack_48 [4];
  uint local_38;
  uint uStack_34;
  uint uStack_30;
  uint local_2c;
  
  bVar26 = 0x7ffe < param_6 >> 0x10;
  if (bVar26 < (bVar26 < (bVar26 < (0xffff8001 < (param_6 >> 0x10) - 0x7fff)))) {
    uVar15 = param_6 >> 0x10;
  }
  else {
    uVar15 = 0;
    if ((param_6 != 0x80000000 || param_4 != 0) || (param_3 != 0 || param_5 != 0)) {
      uVar15 = param_4 | param_6;
    }
    if (((param_3 == 0 && param_5 == 0) && (param_6 == 0x80000000 && param_4 == 0 || uVar15 == 0))
       || ((param_6 == 0x7fff0000 && param_4 == 0) && (param_3 == 0 && param_5 == 0)))
    goto LAB_0040b60a;
    if (0x7ffeffff < param_6 &&
        (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0))) <= 0x7fff0000 - param_6) {
      param_3 = 0;
      param_6 = 0x7fff8000;
      param_4 = 0;
      param_5 = 0;
      goto LAB_0040b60a;
    }
    FUN_0041f15c((undefined8 *)&local_68,0,param_3,param_4,param_5,param_6,0,0,0,0x406f0000);
    uVar15 = (local_5c >> 0x10) - 0x70;
    param_3 = local_68;
    param_4 = uStack_64;
    param_6 = local_5c;
    param_5 = uStack_60;
  }
  uVar1 = *(ushort *)(&DAT_0042dee0 + ((param_6 & 0x1ffff) >> 10) * 2);
  uVar12 = (param_6 & 0x1ffff) << 0xe | param_5 >> 0x12;
  bVar26 = (uVar15 & 1) == 0;
  if (bVar26) {
    uVar12 = param_6 << 0xf | param_5 >> 0x11 | 0x80000000;
  }
  uVar20 = param_3 << 0xe;
  uVar16 = param_5 << 0xe | param_4 >> 0x12;
  if (bVar26) {
    uVar16 = param_5 << 0xf | param_4 >> 0x11;
  }
  uVar13 = (int)((ulonglong)uVar1 * 0x10000 *
                 (ulonglong)
                 (0xc0000000 -
                 (int)(((ulonglong)uVar12 * (ulonglong)uVar1 * 0x10000 >> 0x20) *
                       (ulonglong)uVar1 * 0x10000 >> 0x20)) >> 0x20) << 1;
  uVar2 = (ulonglong)uVar12 * (ulonglong)uVar13 + ((ulonglong)uVar16 * (ulonglong)uVar13 >> 0x20);
  uVar21 = (uint)(uVar2 >> 0x20);
  uVar14 = param_4 << 0xe | param_3 >> 0x12;
  lVar3 = (ulonglong)uVar21 * (ulonglong)uVar13 + ((uVar2 & 0xffffffff) * (ulonglong)uVar13 >> 0x20)
  ;
  iVar23 = (int)lVar3;
  if (bVar26) {
    uVar14 = param_4 << 0xf | param_3 >> 0x11;
    uVar20 = param_3 << 0xf;
  }
  uVar9 = -iVar23;
  uVar11 = (-0x40000000 - (int)((ulonglong)lVar3 >> 0x20)) - (uint)(iVar23 != 0);
  lVar4 = (ulonglong)uVar21 * (ulonglong)uVar9 + ((uVar2 & 0xffffffff) * (ulonglong)uVar9 >> 0x20);
  uVar18 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (uVar2 & 0xffffffff) * (ulonglong)uVar11;
  uVar24 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar26 = CARRY4((uint)lVar3,(uint)lVar4);
  uVar2 = ((ulonglong)uVar11 * (ulonglong)uVar13 + ((ulonglong)uVar9 * (ulonglong)uVar13 >> 0x20)) *
          2;
  uVar9 = (uint)(uVar2 >> 0x20);
  uVar7 = ((ulonglong)uVar21 * (ulonglong)uVar11 +
          (ulonglong)
          CONCAT14(CARRY4(uVar18,uVar24) || CARRY4(uVar18 + uVar24,(uint)bVar26),
                   uVar18 + uVar24 + bVar26)) * 2;
  uVar13 = (uint)(uVar7 >> 0x20);
  lVar3 = (uVar7 & 0xffffffff) * (ulonglong)uVar9;
  uVar11 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)uVar13 * (uVar2 & 0xffffffff) +
          ((uVar7 & 0xffffffff) * (uVar2 & 0xffffffff) >> 0x20);
  uVar21 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar26 = CARRY4((uint)lVar3,(uint)lVar4);
  lVar3 = (ulonglong)uVar13 * (ulonglong)uVar9 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar11) || CARRY4(uVar21 + uVar11,(uint)bVar26),
                   uVar21 + uVar11 + bVar26);
  iVar23 = (int)lVar3;
  uVar13 = -iVar23;
  uVar21 = (-0x40000000 - (int)((ulonglong)lVar3 >> 0x20)) - (uint)(iVar23 != 0);
  lVar4 = (ulonglong)uVar9 * (ulonglong)uVar13 + ((uVar2 & 0xffffffff) * (ulonglong)uVar13 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (uVar2 & 0xffffffff) * (ulonglong)uVar21;
  uVar11 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar26 = CARRY4((uint)lVar3,(uint)lVar4);
  uVar7 = ((ulonglong)uVar9 * (ulonglong)uVar21 +
          (ulonglong)
          CONCAT14(CARRY4(uVar13,uVar11) || CARRY4(uVar13 + uVar11,(uint)bVar26),
                   uVar13 + uVar11 + bVar26)) * 2;
  uVar2 = (uVar7 & 0xffffffff) * (ulonglong)uVar16;
  uVar11 = (uint)uVar2;
  uVar13 = (uint)(uVar7 >> 0x20);
  lVar4 = (ulonglong)uVar13 * (ulonglong)uVar16 + (uVar2 >> 0x20);
  uVar16 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (uVar7 & 0xffffffff) * (ulonglong)uVar12;
  uVar18 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar9 = (uint)(lVar4 + lVar3);
  lVar5 = (ulonglong)uVar13 * (ulonglong)uVar20 + ((uVar7 & 0xffffffff) * (ulonglong)uVar20 >> 0x20)
  ;
  uVar21 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar4 = (ulonglong)uVar13 * (ulonglong)uVar12 +
          (ulonglong)
          CONCAT14(CARRY4(uVar16,uVar18) ||
                   CARRY4(uVar16 + uVar18,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar3) >> 0x20));
  uVar12 = (uint)lVar4;
  lVar3 = (uVar7 & 0xffffffff) * (ulonglong)uVar14;
  uVar16 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar26 = CARRY4((uint)lVar5,(uint)lVar3);
  lVar3 = (ulonglong)uVar13 * (ulonglong)uVar14 +
          (ulonglong)
          CONCAT14(CARRY4(uVar21,uVar16) || CARRY4(uVar21 + uVar16,(uint)bVar26),
                   uVar21 + uVar16 + bVar26);
  uVar16 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar8 = lVar3 + CONCAT44(uVar9,uVar11);
  bVar26 = CARRY4(uVar16,uVar9) || CARRY4(uVar16 + uVar9,(uint)CARRY4((uint)lVar3,uVar11));
  uVar25 = (uint)(uVar8 >> 0x20);
  uVar21 = uVar12 + bVar26;
  uVar14 = (int)((ulonglong)lVar4 >> 0x20) + (uint)CARRY4(uVar12,(uint)bVar26);
  uVar2 = (ulonglong)uVar21 * (uVar7 & 0xffffffff);
  uVar24 = (uint)uVar2;
  lVar5 = (ulonglong)uVar14 * (uVar7 & 0xffffffff) + (uVar2 >> 0x20);
  uVar12 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (ulonglong)uVar21 * (ulonglong)uVar13;
  uVar16 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar11 = (uint)(lVar5 + lVar3);
  lVar6 = (ulonglong)uVar25 * (uVar7 & 0xffffffff) +
          ((uVar8 & 0xffffffff) * (uVar7 & 0xffffffff) >> 0x20);
  uVar9 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar4 = (uVar8 & 0xffffffff) * (ulonglong)uVar13;
  uVar18 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar14 * (ulonglong)uVar13 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar16) ||
                   CARRY4(uVar12 + uVar16,(uint)CARRY4((uint)lVar3,(uint)lVar5)),
                   (int)((ulonglong)(lVar5 + lVar3) >> 0x20));
  uVar12 = (uint)lVar3;
  bVar26 = CARRY4((uint)lVar6,(uint)lVar4);
  lVar4 = (ulonglong)uVar25 * (ulonglong)uVar13 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar18) || CARRY4(uVar9 + uVar18,(uint)bVar26),
                   uVar9 + uVar18 + bVar26);
  uVar16 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = lVar4 + CONCAT44(uVar11,uVar24);
  iVar23 = (int)lVar5;
  bVar27 = CARRY4(uVar11,uVar16) || CARRY4(uVar11 + uVar16,(uint)CARRY4(uVar24,(uint)lVar4));
  iVar17 = (int)((ulonglong)lVar5 >> 0x20);
  iVar10 = uVar12 + bVar27;
  bVar26 = (uint)-iVar17 < (uint)(iVar23 == 0);
  uVar24 = -(uint)(iVar23 != 0) - iVar17;
  uVar16 = -(uint)!bVar26 - iVar10;
  uVar18 = (-0x40000000 - ((int)((ulonglong)lVar3 >> 0x20) + (uint)CARRY4(uVar12,(uint)bVar27))) -
           (uint)((uint)bVar26 <= (uint)-iVar10);
  uVar12 = (uint)((ulonglong)uVar16 * (ulonglong)uVar21);
  lVar4 = (ulonglong)uVar18 * (ulonglong)uVar21 + ((ulonglong)uVar16 * (ulonglong)uVar21 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar16 * (ulonglong)uVar14;
  uVar13 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar22 = (uint)(lVar4 + lVar3);
  lVar5 = (ulonglong)uVar18 * (uVar8 & 0xffffffff) +
          ((ulonglong)uVar16 * (uVar8 & 0xffffffff) >> 0x20);
  uVar11 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = (uint)((ulonglong)uVar16 * (ulonglong)uVar25 >> 0x20);
  lVar4 = (ulonglong)uVar18 * (ulonglong)uVar14 +
          (ulonglong)
          CONCAT14(CARRY4(uVar13,uVar9) ||
                   CARRY4(uVar13 + uVar9,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar3) >> 0x20));
  uVar9 = (uint)lVar4;
  bVar26 = CARRY4((uint)lVar5,(uint)((ulonglong)uVar16 * (ulonglong)uVar25));
  lVar3 = (ulonglong)uVar18 * (ulonglong)uVar25 +
          (ulonglong)
          CONCAT14(CARRY4(uVar11,uVar19) || CARRY4(uVar11 + uVar19,(uint)bVar26),
                   uVar11 + uVar19 + bVar26);
  uVar16 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar6 = lVar3 + CONCAT44(uVar22,uVar12);
  bVar27 = CARRY4(uVar16,uVar22) || CARRY4(uVar16 + uVar22,(uint)CARRY4(uVar12,(uint)lVar3));
  uVar16 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar11 = uVar9 + bVar27;
  lVar5 = (ulonglong)uVar24 * (ulonglong)uVar21 +
          ((ulonglong)(uint)-iVar23 * (ulonglong)uVar21 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (ulonglong)(uint)-iVar23 * (ulonglong)uVar14;
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar26 = CARRY4((uint)lVar3,(uint)lVar5);
  lVar3 = (ulonglong)uVar24 * (ulonglong)uVar14 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar13) || CARRY4(uVar12 + uVar13,(uint)bVar26),
                   uVar12 + uVar13 + (uint)bVar26);
  uVar14 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar12 = (uint)(lVar6 + lVar3);
  bVar28 = CARRY4(uVar16,uVar14) || CARRY4(uVar16 + uVar14,(uint)CARRY4((uint)lVar3,(uint)lVar6));
  uVar16 = (uint)((ulonglong)(lVar6 + lVar3) >> 0x20);
  uVar13 = uVar11 + bVar28;
  bVar26 = uVar16 < (3 < uVar12);
  uVar14 = uVar16 - (3 >= uVar12);
  uVar21 = uVar13 - (uVar16 == 0 && !bVar26);
  uVar24 = ((int)((ulonglong)lVar4 >> 0x20) + (uint)CARRY4(uVar9,(uint)bVar27) +
           (uint)CARRY4(uVar11,(uint)bVar28)) -
           (uint)(uVar13 == 0 && (uVar16 != 0 || bVar26) <= uVar13);
  uVar18 = uVar21 >> 0xd | uVar24 * 0x80000;
  uVar11 = uVar14 >> 0xd | uVar21 * 0x80000;
  uVar21 = uVar12 - 4 >> 0xd | uVar14 * 0x80000;
  uVar9 = uVar24 >> 0xd;
  uVar16 = (uint)((ulonglong)uVar18 * (ulonglong)uVar21);
  uVar19 = (uint)((ulonglong)uVar21 * (ulonglong)uVar21);
  lVar4 = (ulonglong)uVar11 * (ulonglong)uVar21 + ((ulonglong)uVar21 * (ulonglong)uVar21 >> 0x20);
  uVar14 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar21;
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar13 = (uint)(lVar4 + lVar3);
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar11 +
          (ulonglong)
          CONCAT14(CARRY4(uVar12,uVar14) ||
                   CARRY4(uVar12 + uVar14,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar3) >> 0x20)) +
          CONCAT44(uVar9 * uVar21 +
                   uVar18 * uVar11 + (int)((ulonglong)uVar18 * (ulonglong)uVar21 >> 0x20) * 2 +
                   uVar18 * uVar11 + uVar9 * uVar21 + (uint)CARRY4(uVar16,uVar16),uVar16 * 2);
  uVar12 = (uint)lVar3;
  uVar22 = uVar19 + uVar21;
  bVar26 = CARRY4(uVar13,uVar11) || CARRY4(uVar13 + uVar11,(uint)CARRY4(uVar19,uVar21));
  uVar13 = uVar13 + uVar11 + CARRY4(uVar19,uVar21);
  uVar14 = uVar12 + uVar18 + bVar26;
  uVar16 = (int)((ulonglong)lVar3 >> 0x20) + uVar20 * -4 +
           (uVar24 >> 0xd) + (uint)(CARRY4(uVar12,uVar18) || CARRY4(uVar12 + uVar18,(uint)bVar26));
  uVar12 = -((int)uVar16 >> 0x1f);
  param_3 = uVar21 + uVar12;
  bVar26 = CARRY4(uVar11,(uint)CARRY4(uVar21,uVar12));
  param_4 = uVar11 + CARRY4(uVar21,uVar12);
  param_5 = uVar18 + bVar26;
  uVar12 = uVar21 + uVar22;
  bVar27 = CARRY4(uVar11,uVar13) || CARRY4(uVar11 + uVar13,(uint)CARRY4(uVar21,uVar22));
  uVar11 = uVar11 + uVar13 + CARRY4(uVar21,uVar22);
  param_6 = uVar9 + CARRY4(uVar18,(uint)bVar26) & 0xffff | uVar15 * 0x8000 + 0x1fff8000 & 0xffff0000
  ;
  uVar15 = uVar18 + uVar14 + bVar27;
  bVar26 = CARRY4(uVar11,(uint)(0xfffffffe < uVar12));
  uVar20 = uVar9 + uVar16 + (uint)(CARRY4(uVar18,uVar14) || CARRY4(uVar18 + uVar14,(uint)bVar27)) +
           (uint)CARRY4(uVar15,(uint)bVar26);
  if ((uVar15 + bVar26 != 0 || uVar12 != 0xffffffff) ||
      (uVar11 + (0xfffffffe < uVar12) != 0 || uVar20 != 0)) {
    auStack_48[1] = 0;
    auStack_48[2] = 0;
    auStack_48[0] = 0;
    auStack_48[3] = (uVar20 ^ uVar16) & 0x80000000 | 0x10000;
    local_58 = param_3;
    uStack_54 = param_4;
    uStack_50 = param_5;
    local_4c = param_6;
    FUN_004201e0(&local_38,&local_58,auStack_48);
    param_3 = local_38;
    param_4 = uStack_34;
    param_6 = local_2c;
    param_5 = uStack_30;
  }
LAB_0040b60a:
  *param_1 = param_3;
  param_1[1] = param_4;
  param_1[2] = param_5;
  param_1[3] = param_6;
  return;
}

