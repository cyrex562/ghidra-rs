
uint FUN_1001e12c(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 undefined4 param_6,uint param_7,uint param_8,uint param_9)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  byte bVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  uint uVar18;
  uint uVar19;
  int iVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  uint uVar28;
  uint uVar29;
  uint uVar30;
  bool bVar31;
  bool bVar32;
  bool bVar33;
  bool bVar34;
  byte in_Q;
  uint in_cpsr;
  uint local_a8;
  uint local_a4;
  uint local_98;
  int local_94;
  uint local_78;
  uint local_74;
  uint local_6c;
  uint local_58 [13];
  
  uVar30 = param_9 ^ param_5;
  uVar15 = param_5 & 0x7fff;
  uVar13 = param_9 & 0x7fff;
  uVar25 = uVar30 & 0x8000;
  uVar9 = uVar15 - 0x7fff & 0xffff;
  local_78 = 0;
  bVar31 = 0x8001 < uVar9;
  if (bVar31) {
    uVar9 = uVar13 - 0x7fff & 0xffff;
  }
  local_74 = param_3;
  local_6c = param_4;
  if (!(bVar31 && 0x8001 < uVar9)) {
    uVar9 = 0x80000000;
    if (!(uVar15 < 0x7fff ||
         0x7fff - uVar15 <
         (uint)(param_4 < 0x80000000 || 0x80000000 - param_4 < (uint)(param_3 == 0)))) {
      uVar13 = param_4 | 0x40000000;
      uVar25 = param_5;
      goto LAB_1001e6f2;
    }
    if (!(uVar13 < 0x7fff ||
         0x7fff - uVar13 <
         (uint)(param_8 < 0x80000000 || 0x80000000 - param_8 < (uint)(param_7 == 0)))) {
      uVar13 = param_8 | 0x40000000;
      param_3 = param_7;
      uVar25 = param_9;
      goto LAB_1001e6f2;
    }
    if (param_4 == 0x80000000 && (uVar15 == 0x7fff && param_3 == 0)) {
      uVar25 = 0x7fff;
      uVar9 = param_8 ^ 0x80000000 | uVar13 ^ 0x7fff | param_7;
      uVar13 = 0x80000000;
      param_3 = 0;
      if (uVar9 == 0) {
        uVar13 = 0xc0000000;
      }
      else {
        uVar25 = uVar30 | 0x7fff;
      }
      goto LAB_1001e6f2;
    }
    uVar9 = 0;
    if (param_8 != 0x80000000 || (uVar13 != 0x7fff || param_7 != 0)) {
      if ((param_3 != 0 || uVar15 != 0) || param_4 != 0) {
        if ((param_7 == 0 && uVar13 == 0) && param_8 == 0) {
          uVar9 = 0x7fff;
          uVar25 = uVar30 | 0x7fff;
          uVar13 = 0x80000000;
          param_3 = 0;
          goto LAB_1001e6f2;
        }
        if (uVar15 == 0 && (0x7fffffff < param_4) <= uVar15) {
          uVar9 = LZCOUNT(param_3) + 0x20;
          local_58[10] = 0;
          local_58[0xb] = 0;
          local_58[6] = 0;
          local_58[7] = 0;
          local_58[4] = 0;
          local_58[5] = 0;
          local_58[8] = param_3;
          local_58[9] = param_4;
          if (param_4 != 0) {
            uVar9 = LZCOUNT(param_4);
          }
          uVar19 = uVar9 & 0x1f;
          iVar20 = -(uVar9 >> 3 & 0xc);
          local_74 = *(uint *)((int)local_58 + iVar20 + 0x20);
          uVar12 = *(uint *)((int)local_58 + iVar20 + 0x24);
          local_6c = uVar12 << uVar19 | (local_74 >> 1) >> (uVar19 ^ 0x1f);
          local_94 = 1 - uVar9;
          local_98 = (*(int *)((int)local_58 + iVar20 + 0x28) << uVar19 |
                     (uVar12 >> 1) >> (uVar19 ^ 0x1f)) & 0xffff;
          local_74 = local_74 << uVar19;
        }
        else {
          local_98 = 0;
          local_94 = 0;
        }
        if (uVar13 == 0 && (0x7fffffff < param_8) <= uVar13) {
          local_58[2] = 0;
          local_58[3] = 0;
          local_58[0] = param_7;
          local_58[1] = param_8;
          uVar9 = LZCOUNT(param_7) + 0x20;
          if (param_8 != 0) {
            uVar9 = LZCOUNT(param_8);
          }
          uVar19 = uVar9 & 0x1f;
          iVar20 = -(uVar9 >> 3 & 0xc);
          uVar12 = *(uint *)((int)local_58 + iVar20 + 4);
          local_94 = uVar9 + local_94 + -1;
          param_8 = uVar12 << uVar19 | (*(uint *)((int)local_58 + iVar20) >> 1) >> (uVar19 ^ 0x1f);
          param_7 = *(uint *)((int)local_58 + iVar20) << uVar19;
          local_78 = (*(int *)((int)local_58 + iVar20 + 8) << uVar19 |
                     (uVar12 >> 1) >> (uVar19 ^ 0x1f)) & 0xffff;
        }
        else {
          local_78 = 0;
        }
        goto LAB_1001e1b4;
      }
      uVar9 = param_7 | uVar13 | param_8;
      if (uVar9 == 0) {
        uVar9 = 0x80000000;
        uVar13 = 0xc0000000;
        param_3 = 0;
        uVar25 = 0x7fff;
        goto LAB_1001e6f2;
      }
    }
    param_3 = 0;
    uVar13 = 0;
    goto LAB_1001e6f2;
  }
  local_94 = 0;
  local_98 = 0;
LAB_1001e1b4:
  uVar19 = 0xf9de6484 - param_7;
  uVar12 = (0x7504f333 - param_8) - (uint)(0xf9de6484 < param_7);
  lVar4 = (ulonglong)param_8 * (ulonglong)uVar19 + ((ulonglong)param_7 * (ulonglong)uVar19 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar27 = (uint)((ulonglong)param_7 * (ulonglong)uVar12 >> 0x20);
  bVar31 = CARRY4((uint)lVar4,(uint)((ulonglong)param_7 * (ulonglong)uVar12));
  lVar5 = (ulonglong)param_8 * (ulonglong)uVar12 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar27) || CARRY4(uVar9 + uVar27,(uint)bVar31),
                   uVar9 + uVar27 + bVar31);
  lVar3 = (ulonglong)uVar19 * (ulonglong)local_78 + CONCAT44(uVar12 * local_78,(int)lVar5);
  iVar20 = (int)lVar3;
  uVar9 = -iVar20;
  lVar4 = (ulonglong)uVar9 * (ulonglong)uVar12;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar27 = -(uint)(iVar20 != 0) -
           ((int)((ulonglong)lVar5 >> 0x20) + (int)((ulonglong)lVar3 >> 0x20));
  lVar5 = (ulonglong)uVar27 * (ulonglong)uVar19 + ((ulonglong)uVar9 * (ulonglong)uVar19 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = ((ulonglong)uVar27 * (ulonglong)uVar12 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar22) ||
                   CARRY4(uVar9 + uVar22,(uint)CARRY4((uint)lVar4,(uint)lVar5)),
                   (int)((ulonglong)(lVar4 + lVar5) >> 0x20))) * 2;
  uVar12 = (uint)(lVar4 + lVar5) >> 0x1f | (uint)lVar3;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar27 = (uint)((ulonglong)uVar12 * (ulonglong)param_8 >> 0x20);
  lVar4 = (ulonglong)uVar19 * (ulonglong)param_7 + ((ulonglong)uVar12 * (ulonglong)param_7 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar31 = CARRY4((uint)((ulonglong)uVar12 * (ulonglong)param_8),(uint)lVar4);
  lVar4 = (ulonglong)uVar19 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar27) || CARRY4(uVar9 + uVar27,(uint)bVar31),
                   uVar9 + uVar27 + bVar31);
  lVar5 = (ulonglong)local_78 * (ulonglong)uVar12 + CONCAT44(local_78 * uVar19,(int)lVar4);
  iVar20 = (int)lVar5;
  uVar9 = -iVar20;
  uVar27 = -(uint)(iVar20 != 0) -
           ((int)((ulonglong)lVar4 >> 0x20) + (int)((ulonglong)lVar5 >> 0x20));
  lVar4 = (ulonglong)uVar12 * (ulonglong)uVar27;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = (ulonglong)uVar19 * (ulonglong)uVar9 + ((ulonglong)uVar12 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = ((ulonglong)uVar19 * (ulonglong)uVar27 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar22) ||
                   CARRY4(uVar9 + uVar22,(uint)CARRY4((uint)lVar4,(uint)lVar5)),
                   (int)((ulonglong)(lVar4 + lVar5) >> 0x20))) * 2;
  uVar19 = (uint)(lVar4 + lVar5) >> 0x1f | (uint)lVar3;
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar27 = (uint)((ulonglong)uVar19 * (ulonglong)param_8 >> 0x20);
  lVar4 = (ulonglong)uVar12 * (ulonglong)param_7 + ((ulonglong)uVar19 * (ulonglong)param_7 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar31 = CARRY4((uint)lVar4,(uint)((ulonglong)uVar19 * (ulonglong)param_8));
  lVar4 = (ulonglong)uVar12 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar27) || CARRY4(uVar9 + uVar27,(uint)bVar31),
                   uVar9 + uVar27 + bVar31);
  lVar5 = (ulonglong)local_78 * (ulonglong)uVar19 + CONCAT44(local_78 * uVar12,(int)lVar4);
  iVar20 = (int)lVar5;
  uVar9 = -iVar20;
  uVar27 = -(uint)(iVar20 != 0) -
           ((int)((ulonglong)lVar4 >> 0x20) + (int)((ulonglong)lVar5 >> 0x20));
  lVar4 = (ulonglong)uVar19 * (ulonglong)uVar27;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = (ulonglong)uVar12 * (ulonglong)uVar9 + ((ulonglong)uVar19 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = ((ulonglong)uVar12 * (ulonglong)uVar27 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar22) ||
                   CARRY4(uVar9 + uVar22,(uint)CARRY4((uint)lVar5,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar5) >> 0x20))) * 2;
  uVar12 = (uint)(lVar4 + lVar5) >> 0x1f | (uint)lVar3;
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar27 = (uint)((ulonglong)uVar12 * (ulonglong)param_8 >> 0x20);
  lVar4 = (ulonglong)uVar19 * (ulonglong)param_7 + ((ulonglong)uVar12 * (ulonglong)param_7 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar31 = CARRY4((uint)lVar4,(uint)((ulonglong)uVar12 * (ulonglong)param_8));
  lVar4 = (ulonglong)uVar19 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar27) || CARRY4(uVar9 + uVar27,(uint)bVar31),
                   uVar9 + uVar27 + bVar31);
  lVar5 = (ulonglong)local_78 * (ulonglong)uVar12 + CONCAT44(local_78 * uVar19,(int)lVar4);
  iVar20 = (int)lVar5;
  uVar9 = -iVar20;
  uVar27 = -(uint)(iVar20 != 0) -
           ((int)((ulonglong)lVar4 >> 0x20) + (int)((ulonglong)lVar5 >> 0x20));
  lVar4 = (ulonglong)uVar12 * (ulonglong)uVar27;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = (ulonglong)uVar19 * (ulonglong)uVar9 + ((ulonglong)uVar12 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = ((ulonglong)uVar19 * (ulonglong)uVar27 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar22) ||
                   CARRY4(uVar9 + uVar22,(uint)CARRY4((uint)lVar5,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar5) >> 0x20))) * 2;
  uVar19 = (uint)(lVar4 + lVar5) >> 0x1f | (uint)lVar3;
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar27 = (uint)((ulonglong)uVar19 * (ulonglong)param_8 >> 0x20);
  lVar4 = (ulonglong)uVar12 * (ulonglong)param_7 + ((ulonglong)uVar19 * (ulonglong)param_7 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar31 = CARRY4((uint)lVar4,(uint)((ulonglong)uVar19 * (ulonglong)param_8));
  lVar4 = (ulonglong)uVar12 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar27) || CARRY4(uVar9 + uVar27,(uint)bVar31),
                   uVar9 + uVar27 + bVar31);
  lVar5 = (ulonglong)local_78 * (ulonglong)uVar19 + CONCAT44(local_78 * uVar12,(int)lVar4);
  iVar20 = (int)lVar5;
  uVar9 = -iVar20;
  uVar27 = -(uint)(iVar20 != 0) -
           ((int)((ulonglong)lVar4 >> 0x20) + (int)((ulonglong)lVar5 >> 0x20));
  lVar4 = (ulonglong)uVar19 * (ulonglong)uVar27;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar5 = (ulonglong)uVar12 * (ulonglong)uVar9 + ((ulonglong)uVar19 * (ulonglong)uVar9 >> 0x20);
  uVar9 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = ((ulonglong)uVar12 * (ulonglong)uVar27 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar22) ||
                   CARRY4(uVar9 + uVar22,(uint)CARRY4((uint)lVar5,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar5) >> 0x20))) * 2;
  uVar9 = (uint)(lVar4 + lVar5) >> 0x1f | (uint)lVar3;
  uVar26 = uVar9 - 1;
  uVar21 = (int)((ulonglong)lVar3 >> 0x20) - (uint)(uVar9 == 0);
  uVar1 = (ulonglong)uVar26 * (ulonglong)param_8;
  uVar19 = (uint)(uVar1 >> 0x20);
  uVar9 = (uint)((ulonglong)uVar21 * (ulonglong)param_7 >> 0x20);
  lVar4 = (ulonglong)uVar21 * (ulonglong)param_7 + ((ulonglong)uVar19 << 0x20 | uVar1 & 0xffffffff);
  uVar27 = (uint)lVar4;
  iVar20 = (int)((ulonglong)uVar26 * (ulonglong)param_7);
  uVar12 = (uint)((ulonglong)uVar26 * (ulonglong)param_7 >> 0x20);
  lVar4 = (ulonglong)uVar21 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar19) ||
                   CARRY4(uVar9 + uVar19,
                          (uint)CARRY4((uint)((ulonglong)uVar21 * (ulonglong)param_7),(uint)uVar1)),
                   (int)((ulonglong)lVar4 >> 0x20));
  uVar9 = (uint)lVar4;
  iVar17 = uVar9 + CARRY4(uVar12,uVar27);
  uVar19 = -iVar20;
  bVar31 = -(uVar12 + uVar27) < (uint)(iVar20 == 0);
  uVar11 = -(uint)(iVar20 != 0) - (uVar12 + uVar27);
  uVar22 = -(uint)!bVar31 - iVar17;
  uVar12 = -(uint)((uint)bVar31 <= (uint)-iVar17) -
           ((int)((ulonglong)lVar4 >> 0x20) + (uint)CARRY4(uVar9,(uint)CARRY4(uVar12,uVar27)));
  uVar1 = (ulonglong)uVar22 * (ulonglong)uVar26;
  uVar16 = (uint)(uVar1 >> 0x20);
  uVar2 = (ulonglong)uVar12 * (ulonglong)uVar26;
  uVar9 = (uint)(uVar2 >> 0x20);
  lVar4 = (ulonglong)uVar22 * (ulonglong)uVar21 + ((ulonglong)uVar9 << 0x20 | uVar2 & 0xffffffff);
  uVar28 = (uint)lVar4;
  uVar27 = (uint)((ulonglong)uVar22 * (ulonglong)uVar21 >> 0x20);
  lVar6 = (ulonglong)uVar12 * (ulonglong)uVar21 +
          (ulonglong)
          CONCAT14(CARRY4(uVar9,uVar27) ||
                   CARRY4(uVar9 + uVar27,
                          (uint)CARRY4((uint)((ulonglong)uVar22 * (ulonglong)uVar21),(uint)uVar2)),
                   (int)((ulonglong)lVar4 >> 0x20));
  uVar22 = (uint)lVar6;
  lVar4 = (ulonglong)uVar11 * (ulonglong)uVar21 + ((ulonglong)uVar16 << 0x20 | uVar1 & 0xffffffff);
  uVar27 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar2 = (ulonglong)uVar11 * (ulonglong)uVar26;
  uVar12 = (uint)(uVar2 >> 0x20);
  lVar5 = (ulonglong)uVar19 * (ulonglong)uVar21 + ((ulonglong)uVar12 << 0x20 | uVar2 & 0xffffffff);
  uVar10 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar23 = (uint)((ulonglong)uVar19 * (ulonglong)uVar21 >> 0x20);
  local_a8 = (uint)((ulonglong)uVar11 * (ulonglong)uVar21);
  local_a4 = (uint)((ulonglong)uVar11 * (ulonglong)uVar21 >> 0x20);
  uVar9 = (uint)(CARRY4(uVar16,local_a4) ||
                CARRY4(uVar16 + local_a4,(uint)CARRY4(local_a8,(uint)uVar1)));
  bVar31 = CARRY4(uVar23,uVar12) ||
           CARRY4(uVar23 + uVar12,
                  (uint)CARRY4((uint)uVar2,(uint)((ulonglong)uVar19 * (ulonglong)uVar21)));
  uVar12 = (uint)bVar31;
  lVar3 = lVar4 + (ulonglong)CONCAT14(bVar31,uVar10);
  uVar11 = (uint)lVar3;
  bVar32 = CARRY4(uVar27,uVar12) || CARRY4(uVar27 + uVar12,(uint)CARRY4(uVar10,(uint)lVar4));
  uVar12 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar10 = uVar9 + bVar32;
  uVar27 = uVar12 + uVar28;
  uVar16 = uVar10 + uVar22 + (uint)CARRY4(uVar12,uVar28);
  bVar33 = CARRY4((uint)lVar5,(uint)((ulonglong)uVar19 * (ulonglong)uVar26 >> 0x20));
  bVar31 = CARRY4(uVar11,(uint)bVar33);
  uVar11 = uVar11 + bVar33;
  bVar33 = CARRY4(uVar27,(uint)bVar31);
  uVar27 = uVar27 + bVar31;
  uVar19 = uVar16 + bVar33;
  uVar18 = uVar11 - 2;
  bVar31 = uVar27 < (1 < uVar11);
  uVar24 = uVar27 - (1 >= uVar11);
  uVar11 = uVar19 - (uVar27 == 0 && !bVar31);
  uVar21 = ((uint)CARRY4(uVar9,(uint)bVar32) + (uint)CARRY4(uVar10,(uint)CARRY4(uVar12,uVar28)) +
            (int)((ulonglong)lVar6 >> 0x20) +
            (uint)(CARRY4(uVar10,uVar22) || CARRY4(uVar10 + uVar22,(uint)CARRY4(uVar12,uVar28))) +
           (uint)CARRY4(uVar16,(uint)bVar33)) -
           (uint)(uVar19 == 0 && (uVar27 != 0 || bVar31) <= uVar19);
  uVar29 = local_6c << 2 | local_74 >> 0x1e;
  uVar1 = (ulonglong)uVar29 * (ulonglong)uVar21;
  uVar12 = (uint)(uVar1 >> 0x20);
  uVar16 = (local_98 & 0x3fff) << 2 | local_6c >> 0x1e;
  uVar2 = (ulonglong)(local_74 << 2);
  uVar9 = (uint)((ulonglong)uVar11 * (ulonglong)uVar16 >> 0x20);
  lVar4 = (ulonglong)uVar11 * (ulonglong)uVar16 + ((ulonglong)uVar12 << 0x20 | uVar1 & 0xffffffff);
  uVar27 = (uint)lVar4;
  uVar14 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar31 = CARRY4(uVar9,uVar12) ||
           CARRY4(uVar9 + uVar12,
                  (uint)CARRY4((uint)((ulonglong)uVar11 * (ulonglong)uVar16),(uint)uVar1));
  uVar1 = (ulonglong)uVar24 * (ulonglong)uVar29;
  uVar12 = (uint)(uVar1 >> 0x20);
  uVar9 = (uint)bVar31;
  uVar22 = (uint)((ulonglong)uVar18 * (ulonglong)uVar16 >> 0x20);
  lVar6 = (ulonglong)uVar18 * (ulonglong)uVar16 + ((ulonglong)uVar12 << 0x20 | uVar1 & 0xffffffff);
  uVar19 = (uint)((ulonglong)lVar6 >> 0x20);
  uVar12 = (uint)(CARRY4(uVar22,uVar12) ||
                 CARRY4(uVar22 + uVar12,
                        (uint)CARRY4((uint)((ulonglong)uVar18 * (ulonglong)uVar16),(uint)uVar1)));
  lVar4 = uVar11 * uVar2;
  uVar22 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar33 = CARRY4(uVar19,uVar22) || CARRY4(uVar19 + uVar22,(uint)CARRY4((uint)lVar4,(uint)lVar6));
  uVar22 = (uint)((ulonglong)(lVar6 + lVar4) >> 0x20);
  lVar5 = (ulonglong)uVar21 * (ulonglong)uVar16;
  uVar23 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = (uint)CARRY4(uVar12,(uint)bVar33);
  lVar3 = lVar5 + (ulonglong)CONCAT14(bVar31,uVar14);
  uVar10 = (uint)lVar3;
  uVar26 = (uint)((ulonglong)lVar3 >> 0x20);
  bVar31 = ((in_cpsr | (uint)(byte)(bVar33 << 2 | in_Q) << 0x1b) >> 0x1d & 1) != 0;
  bVar33 = CARRY4(uVar27,uVar12) || CARRY4(uVar27 + uVar12,(uint)bVar31);
  uVar27 = uVar27 + uVar12 + bVar31;
  bVar31 = CARRY4(uVar19,uVar10) || CARRY4(uVar19 + uVar10,(uint)bVar33);
  uVar19 = uVar19 + uVar10 + bVar33;
  uVar10 = uVar26 + bVar31;
  uVar1 = uVar2 * uVar21;
  uVar12 = (uint)(uVar1 >> 0x20);
  lVar3 = (ulonglong)uVar11 * (ulonglong)uVar29;
  uVar28 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar7 = (ulonglong)uVar24 * (ulonglong)uVar16 + ((ulonglong)uVar12 << 0x20 | uVar1 & 0xffffffff);
  uVar11 = (uint)((ulonglong)lVar7 >> 0x20);
  uVar21 = (uint)((ulonglong)uVar24 * (ulonglong)uVar16 >> 0x20);
  uVar12 = (uint)(CARRY4(uVar12,uVar21) ||
                 CARRY4(uVar12 + uVar21,
                        (uint)CARRY4((uint)uVar1,(uint)((ulonglong)uVar24 * (ulonglong)uVar16))));
  uVar16 = (uint)(lVar3 + lVar7);
  bVar33 = CARRY4(uVar11,uVar28) || CARRY4(uVar11 + uVar28,(uint)CARRY4((uint)lVar7,(uint)lVar3));
  uVar21 = (uint)((ulonglong)(lVar3 + lVar7) >> 0x20);
  uVar11 = uVar12 + bVar33;
  uVar12 = (uint)CARRY4(uVar12,(uint)bVar33);
  uVar28 = uVar27 + uVar21;
  bVar33 = CARRY4(uVar19,uVar11) || CARRY4(uVar19 + uVar11,(uint)CARRY4(uVar27,uVar21));
  uVar19 = uVar19 + uVar11 + CARRY4(uVar27,uVar21);
  uVar21 = uVar10 + uVar12 + bVar33;
  uVar2 = uVar24 * uVar2;
  uVar11 = (uint)(uVar2 >> 0x20);
  uVar27 = (uint)((ulonglong)uVar18 * (ulonglong)uVar29 >> 0x20);
  uVar27 = (uint)(CARRY4(uVar11,uVar27) ||
                 CARRY4(uVar11 + uVar27,
                        (uint)CARRY4((uint)((ulonglong)uVar18 * (ulonglong)uVar29),(uint)uVar2)));
  bVar32 = CARRY4((uint)(lVar6 + lVar4),
                  (uint)((ulonglong)uVar18 * (ulonglong)uVar29 +
                         ((ulonglong)uVar11 << 0x20 | uVar2 & 0xffffffff) >> 0x20));
  uVar11 = uVar27 + uVar22 + (uint)bVar32;
  uVar27 = (uint)(CARRY4(uVar27,uVar22) || CARRY4(uVar27 + uVar22,(uint)bVar32));
  uVar22 = (uint)CARRY4(uVar27,(uint)CARRY4(uVar11,uVar16));
  bVar32 = CARRY4(uVar28,uVar27) || CARRY4(uVar28 + uVar27,(uint)CARRY4(uVar11,uVar16));
  uVar28 = uVar28 + uVar27 + CARRY4(uVar11,uVar16);
  bVar34 = CARRY4(uVar19,uVar22) || CARRY4(uVar19 + uVar22,(uint)bVar32);
  uVar19 = uVar19 + uVar22 + bVar32;
  iVar20 = uVar21 + bVar34;
  bVar8 = (CARRY4(uVar23,uVar9) || CARRY4(uVar23 + uVar9,(uint)CARRY4((uint)lVar5,uVar14))) +
          CARRY4(uVar26,(uint)bVar31) +
          (CARRY4(uVar10,uVar12) || CARRY4(uVar10 + uVar12,(uint)bVar33)) +
          CARRY4(uVar21,(uint)bVar34);
  local_94 = (uVar15 - uVar13) + local_94;
  if (bVar8 == 0 && (iVar20 != 0) <= bVar8) {
    local_94 = local_94 + -1;
  }
  else {
    uVar9 = uVar19 & 1;
    uVar19 = uVar19 >> 1 | iVar20 * -0x80000000;
    uVar28 = (uint)(uVar9 != 0) << 0x1f | uVar28 >> 1;
  }
  iVar20 = (int)((ulonglong)uVar28 * (ulonglong)param_7);
  uVar9 = -iVar20;
  uVar15 = -(uint)(iVar20 != 0) -
           (uVar19 * param_7 +
           uVar28 * param_8 + (int)((ulonglong)uVar28 * (ulonglong)param_7 >> 0x20));
  if (local_94 < 0x4000) {
    uVar30 = local_94 + 0x3fff;
    if (-0x3fff < local_94) {
      uVar27 = param_8 >> 1 | local_78 << 0x1f;
      uVar12 = uVar30 + CARRY4(uVar19,(uint)(0xfffffffe < uVar28));
      uVar13 = uVar19 + (0xfffffffe < uVar28);
      param_3 = uVar28 + 1;
      if (local_78 >> 1 != 0 ||
          local_78 >> 1 <
          (uint)(uVar15 < uVar27 ||
                uVar27 - uVar15 <
                (uint)(uVar9 <= ((uint)((param_8 & 1) != 0) << 0x1f | param_7 >> 1)))) {
        uVar12 = uVar30;
        uVar13 = uVar19;
        param_3 = uVar28;
      }
      uVar13 = uVar13 | 0x80000000;
      uVar9 = uVar25 | uVar12;
      uVar25 = uVar25 | uVar12 & 0xffff;
      goto LAB_1001e6f2;
    }
    if (((uVar30 != 0) ||
        (uVar13 = local_78 >> 1, uVar30 = param_8 >> 1 | local_78 << 0x1f,
        bVar31 = uVar13 < (uVar15 < uVar30 ||
                          uVar30 - uVar15 <
                          (uint)(uVar9 <= ((uint)((param_8 & 1) != 0) << 0x1f | param_7 >> 1))),
        uVar9 = -(uint)(uVar13 == 0 && !bVar31), uVar13 != 0 || bVar31)) ||
       (uVar9 = uVar19 ^ 0x7fffffff | ~uVar28, uVar9 != 0)) {
      param_3 = 0;
      uVar13 = 0;
      goto LAB_1001e6f2;
    }
    uVar25 = uVar25 | 1;
  }
  else {
    uVar9 = 0x7fff;
    uVar25 = uVar30 | 0x7fff;
  }
  uVar13 = 0x80000000;
  param_3 = 0;
LAB_1001e6f2:
  *(short *)(param_1 + 2) = (short)uVar25;
  *param_1 = param_3;
  param_1[1] = uVar13;
  return uVar9;
}

