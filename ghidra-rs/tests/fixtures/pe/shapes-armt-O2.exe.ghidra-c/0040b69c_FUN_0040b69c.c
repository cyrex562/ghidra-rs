
void FUN_0040b69c(uint *param_1,undefined4 param_2,uint param_3,uint param_4,ushort param_5)

{
  ushort uVar1;
  short sVar2;
  ulonglong uVar3;
  longlong lVar4;
  longlong lVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint unaff_r7;
  uint uVar19;
  uint uVar20;
  uint uVar21;
  uint uVar22;
  uint uVar23;
  uint uVar24;
  uint uVar25;
  uint uVar26;
  uint uVar27;
  bool bVar28;
  uint local_68;
  uint uStack_64;
  ushort local_60;
  uint local_58;
  uint uStack_54;
  ushort local_50;
  uint local_48;
  uint local_44;
  uint local_40;
  undefined4 uStack_3c;
  uint local_38;
  uint uStack_34;
  ushort local_30;
  
  uVar9 = param_5 - 0x7fff;
  uVar18 = (uint)param_5;
  if (uVar9 < 0xffff8002) {
    if ((uVar18 == 0x8000 && param_3 == 0) && param_4 == 0) goto LAB_0040ba5c;
    uVar22 = 0;
    if ((param_3 != 0 || uVar18 != 0) || param_4 != 0) {
      uVar22 = 0x7fff;
      uVar9 = uVar18 ^ 0x7fff | param_3;
      unaff_r7 = param_4 ^ 0x80000000;
    }
    if ((param_3 == 0 && uVar18 == 0) && param_4 == 0 || uVar9 == 0 && unaff_r7 == 0)
    goto LAB_0040ba5c;
    if (uVar22 < uVar18 ||
        uVar18 - uVar22 <
        (uint)(0x80000000 < param_4 || param_4 + 0x80000000 < (uint)(param_3 != 0))) {
      FUN_004207f0(&local_48,(param_4 + 0x80000000) - (uint)(param_3 == 0),param_3,param_4,param_5,0
                   ,param_3,param_4,param_5);
      FUN_0041e2ec(&local_38,uStack_3c,local_48,local_44,local_40,uStack_3c,0,0,0);
      param_3 = local_38;
      param_4 = uStack_34;
      param_5 = local_30;
      goto LAB_0040ba5c;
    }
    FUN_0041f86a(&local_68,0x80000000,param_3,param_4,uVar18,0,0,0x80000000,0x403e);
    uVar18 = local_60 - 0x3f;
    param_3 = local_68;
    param_4 = uStack_64;
  }
  bVar28 = (uVar18 & 1) == 0;
  uVar9 = param_4 << 0xf | param_3 >> 0x11;
  uVar22 = param_4 >> 0x11;
  if (bVar28) {
    uVar22 = param_4 >> 0x10;
  }
  uVar1 = *(ushort *)(&DAT_0042dee0 + ((param_4 & 0x7fffffff) >> 0x19 | (uVar18 & 1) << 6) * 2);
  if (bVar28) {
    uVar9 = param_4 << 0x10 | param_3 >> 0x10;
  }
  uVar14 = uVar9 >> 0x10 | uVar22 << 0x10;
  uVar12 = param_3 << 0xf;
  if (bVar28) {
    uVar12 = param_3 << 0x10;
  }
  uVar7 = uVar12 >> 0x10 | uVar9 << 0x10;
  uVar10 = (int)((ulonglong)uVar1 * 0x10000 *
                 (ulonglong)
                 (0xc0000000 -
                 (int)(((ulonglong)uVar14 * (ulonglong)uVar1 * 0x10000 >> 0x20) *
                       (ulonglong)uVar1 * 0x10000 >> 0x20)) >> 0x20) << 1;
  uVar3 = (ulonglong)uVar10 * (ulonglong)uVar14 + ((ulonglong)uVar10 * (ulonglong)uVar7 >> 0x20);
  uVar16 = (uint)(uVar3 >> 0x20);
  lVar4 = (ulonglong)uVar16 * (ulonglong)uVar10 + ((uVar3 & 0xffffffff) * (ulonglong)uVar10 >> 0x20)
  ;
  iVar15 = (int)lVar4;
  uVar14 = -iVar15;
  uVar8 = (-0x40000000 - (int)((ulonglong)lVar4 >> 0x20)) - (uint)(iVar15 != 0);
  lVar5 = (ulonglong)uVar16 * (ulonglong)uVar14 + ((uVar3 & 0xffffffff) * (ulonglong)uVar14 >> 0x20)
  ;
  uVar13 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar4 = (uVar3 & 0xffffffff) * (ulonglong)uVar8;
  uVar24 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar28 = CARRY4((uint)lVar4,(uint)lVar5);
  uVar3 = ((ulonglong)uVar16 * (ulonglong)uVar8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar13,uVar24) || CARRY4(uVar13 + uVar24,(uint)bVar28),
                   uVar13 + uVar24 + bVar28)) * 2;
  uVar16 = (uint)(uVar3 >> 0x20);
  uVar6 = ((ulonglong)uVar8 * (ulonglong)uVar10 + ((ulonglong)uVar14 * (ulonglong)uVar10 >> 0x20)) *
          2;
  uVar13 = (uint)(uVar6 >> 0x20);
  lVar5 = (ulonglong)uVar16 * (uVar6 & 0xffffffff) +
          ((uVar3 & 0xffffffff) * (uVar6 & 0xffffffff) >> 0x20);
  uVar14 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar4 = (uVar3 & 0xffffffff) * (ulonglong)uVar13;
  uVar8 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar28 = CARRY4((uint)lVar4,(uint)lVar5);
  lVar4 = (ulonglong)uVar16 * (ulonglong)uVar13 +
          (ulonglong)
          CONCAT14(CARRY4(uVar14,uVar8) || CARRY4(uVar14 + uVar8,(uint)bVar28),
                   uVar14 + uVar8 + (uint)bVar28);
  iVar15 = (int)lVar4;
  uVar14 = -iVar15;
  lVar5 = (ulonglong)uVar13 * (ulonglong)uVar14 + ((uVar6 & 0xffffffff) * (ulonglong)uVar14 >> 0x20)
  ;
  uVar10 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar14 = (-0x40000000 - (int)((ulonglong)lVar4 >> 0x20)) - (uint)(iVar15 != 0);
  lVar4 = (uVar6 & 0xffffffff) * (ulonglong)uVar14;
  uVar8 = (uint)((ulonglong)lVar4 >> 0x20);
  bVar28 = CARRY4((uint)lVar4,(uint)lVar5);
  uVar19 = uVar9 >> 8 | uVar22 << 0x18;
  uVar3 = (ulonglong)uVar13 * (ulonglong)uVar14 +
          (ulonglong)
          CONCAT14(CARRY4(uVar8,uVar10) || CARRY4(uVar8 + uVar10,(uint)bVar28),
                   uVar8 + uVar10 + (uint)bVar28);
  uVar6 = uVar3 & 0x7fffffff7fffffff;
  uVar13 = (uint)uVar6 >> 0x17 | (int)(uVar3 * 2 >> 0x20) << 8;
  uVar10 = (uint)(uVar6 >> 0x37);
  lVar4 = (ulonglong)uVar10 * (ulonglong)uVar12 + ((ulonglong)uVar13 * (ulonglong)uVar12 >> 0x20) +
          (ulonglong)uVar13 * (ulonglong)(uVar9 & 0xff);
  uVar17 = uVar22 >> 8;
  uVar1 = (ushort)(uVar6 >> 0x37);
  uVar9 = (int)(short)uVar1 * (int)(short)(uVar9 & 0xff) + (int)((ulonglong)lVar4 >> 0x20);
  uVar20 = (uint)((ulonglong)uVar13 * (ulonglong)uVar19);
  uVar25 = (uint)lVar4 >> 8 | uVar9 * 0x1000000;
  lVar4 = (ulonglong)uVar13 * (ulonglong)uVar17 +
          (ulonglong)uVar10 * (ulonglong)uVar19 + ((ulonglong)uVar13 * (ulonglong)uVar19 >> 0x20);
  uVar14 = (uint)lVar4;
  uVar26 = uVar25 + uVar20;
  uVar16 = (uVar9 & 0xffff) >> 8;
  uVar23 = uVar16 + uVar14 + CARRY4(uVar25,uVar20);
  uVar21 = ((uint)uVar3 & 0x7fffff) >> 0xf;
  uVar24 = (uint)uVar3 << 0x11;
  lVar5 = (ulonglong)uVar21 * (ulonglong)uVar19 + ((ulonglong)uVar24 * (ulonglong)uVar19 >> 0x20) +
          (ulonglong)uVar24 * (ulonglong)uVar17;
  uVar9 = (int)(short)uVar21 * (int)(short)(uVar22 >> 8) + (int)((ulonglong)lVar5 >> 0x20);
  uVar22 = (uint)lVar5 >> 8 | uVar9 * 0x1000000;
  uVar27 = uVar26 + uVar22;
  uVar9 = (uVar9 & 0xffff) >> 8;
  uVar8 = uVar23 + uVar9 + CARRY4(uVar26,uVar22);
  uVar9 = uVar10 * uVar17 +
          (int)((ulonglong)lVar4 >> 0x20) +
          (uint)(CARRY4(uVar16,uVar14) || CARRY4(uVar16 + uVar14,(uint)CARRY4(uVar25,uVar20))) +
          (uint)(CARRY4(uVar23,uVar9) || CARRY4(uVar23 + uVar9,(uint)CARRY4(uVar26,uVar22)));
  uVar20 = uVar8 >> 8 | uVar9 * 0x1000000;
  uVar9 = uVar9 & 0xffff;
  uVar23 = uVar9 >> 8;
  lVar4 = (ulonglong)uVar23 * (ulonglong)uVar24 + ((ulonglong)uVar20 * (ulonglong)uVar24 >> 0x20) +
          (ulonglong)uVar20 * (ulonglong)uVar21;
  sVar2 = (short)(uVar9 >> 8);
  uVar9 = (int)sVar2 * (int)(short)uVar21 + (int)((ulonglong)lVar4 >> 0x20);
  uVar24 = (uint)lVar4 >> 8 | uVar9 * 0x1000000;
  uVar19 = (uint)((ulonglong)uVar20 * (ulonglong)uVar13);
  lVar4 = (ulonglong)uVar20 * (ulonglong)uVar10 +
          (ulonglong)uVar23 * (ulonglong)uVar13 + ((ulonglong)uVar20 * (ulonglong)uVar13 >> 0x20);
  uVar14 = (uint)lVar4;
  uVar21 = uVar19 + uVar24;
  uVar9 = (uVar9 & 0xffff) >> 8;
  uVar17 = uVar14 + uVar9 + CARRY4(uVar19,uVar24);
  uVar8 = uVar8 & 0xff;
  lVar5 = (ulonglong)uVar8 * (ulonglong)uVar13 + ((ulonglong)uVar27 * (ulonglong)uVar13 >> 0x20) +
          (ulonglong)uVar27 * (ulonglong)uVar10;
  uVar22 = (int)(short)uVar8 * (int)(short)uVar1 + (int)((ulonglong)lVar5 >> 0x20);
  uVar13 = (uint)lVar5 >> 8 | uVar22 * 0x1000000;
  iVar15 = uVar13 + uVar21;
  uVar22 = (uVar22 & 0xffff) >> 8;
  iVar11 = uVar17 + uVar22 + CARRY4(uVar13,uVar21);
  uVar16 = -(uint)(iVar15 != 0) - iVar11;
  uVar9 = (0xc000 - (uVar23 * uVar10 +
                     (int)((ulonglong)lVar4 >> 0x20) +
                     (uint)(CARRY4(uVar14,uVar9) ||
                           CARRY4(uVar14 + uVar9,(uint)CARRY4(uVar19,uVar24))) +
                    (uint)(CARRY4(uVar17,uVar22) ||
                          CARRY4(uVar17 + uVar22,(uint)CARRY4(uVar13,uVar21))))) -
          (uint)((uint)(iVar15 == 0) <= (uint)-iVar11);
  uVar22 = uVar9 & 0xffff;
  uVar9 = uVar16 >> 8 | uVar9 * 0x1000000;
  uVar17 = uVar22 >> 8;
  uVar25 = (uint)((ulonglong)uVar9 * (ulonglong)uVar20);
  lVar4 = (ulonglong)uVar17 * (ulonglong)uVar20 + ((ulonglong)uVar9 * (ulonglong)uVar20 >> 0x20) +
          (ulonglong)uVar9 * (ulonglong)uVar23;
  uVar19 = (uint)lVar4;
  lVar5 = (ulonglong)uVar17 * (ulonglong)uVar27 + ((ulonglong)uVar9 * (ulonglong)uVar27 >> 0x20) +
          (ulonglong)uVar9 * (ulonglong)uVar8;
  uVar9 = (int)(short)(uVar22 >> 8) * (int)(short)uVar8 + (int)((ulonglong)lVar5 >> 0x20);
  uVar14 = (uint)lVar5 >> 8 | uVar9 * 0x1000000;
  uVar21 = uVar25 + uVar14;
  uVar9 = (uVar9 & 0xffff) >> 8;
  uVar13 = uVar19 + uVar9 + CARRY4(uVar25,uVar14);
  uVar16 = uVar16 & 0xff;
  lVar5 = (ulonglong)uVar16 * (ulonglong)uVar20 +
          ((ulonglong)(uint)-iVar15 * (ulonglong)uVar20 >> 0x20) +
          (ulonglong)(uint)-iVar15 * (ulonglong)uVar23;
  uVar22 = (int)(short)uVar16 * (int)sVar2 + (int)((ulonglong)lVar5 >> 0x20);
  uVar8 = (uint)lVar5 >> 8 | uVar22 * 0x1000000;
  uVar10 = uVar8 + uVar21;
  uVar22 = (uVar22 & 0xffff) >> 8;
  uVar16 = uVar13 + uVar22 + CARRY4(uVar8,uVar21);
  uVar24 = uVar16 - (3 >= uVar10);
  uVar14 = (uVar17 * uVar23 +
            (int)((ulonglong)lVar4 >> 0x20) +
            (uint)(CARRY4(uVar19,uVar9) || CARRY4(uVar19 + uVar9,(uint)CARRY4(uVar25,uVar14))) +
           (uint)(CARRY4(uVar13,uVar22) || CARRY4(uVar13 + uVar22,(uint)CARRY4(uVar8,uVar21)))) -
           (uint)(uVar16 == 0 && (3 < uVar10) <= uVar16);
  uVar22 = uVar24 >> 0xe | uVar14 * 0x40000;
  uVar14 = uVar14 & 0xffff;
  uVar20 = uVar24 >> 0x16 | uVar14 << 10;
  uVar19 = uVar10 - 4 >> 0xe | uVar24 * 0x40000;
  uVar16 = uVar24 >> 0xe & 0xff;
  lVar4 = (ulonglong)uVar19 * (ulonglong)uVar20;
  uVar13 = (uint)lVar4;
  uVar14 = uVar14 >> 0xe;
  uVar8 = uVar22 + uVar12 * -0x10000;
  uVar9 = uVar13 * 0x200;
  uVar21 = uVar8 + uVar9;
  uVar23 = (uint)((ulonglong)uVar19 * (ulonglong)uVar19);
  lVar5 = (ulonglong)uVar16 * (ulonglong)uVar19 + ((ulonglong)uVar19 * (ulonglong)uVar19 >> 0x20) +
          (ulonglong)uVar16 * (ulonglong)uVar19;
  uVar10 = (uint)lVar5;
  uVar24 = uVar19 + uVar23;
  uVar17 = uVar21 + uVar10 + CARRY4(uVar19,uVar23);
  uVar7 = ((uVar14 - uVar7) - (uint)(uVar22 < uVar12 * 0x10000)) +
          (uVar13 >> 0x17 | (uVar22 * uVar20 + (int)((ulonglong)lVar4 >> 0x20)) * 0x200) +
          (uint)CARRY4(uVar8,uVar9) +
          (int)(short)uVar16 * (int)(short)uVar16 + (int)((ulonglong)lVar5 >> 0x20) +
          (uint)(CARRY4(uVar21,uVar10) || CARRY4(uVar21 + uVar10,(uint)CARRY4(uVar19,uVar23)));
  uVar9 = (uVar7 & 0xffff) >> 0xf;
  param_3 = uVar19 + uVar9;
  uVar8 = uVar19 + uVar24;
  uVar12 = uVar22 + uVar17 + (uint)CARRY4(uVar19,uVar24);
  param_4 = uVar22 + CARRY4(uVar19,uVar9) | 0x80000000;
  uVar9 = uVar7 + uVar14 +
          (uint)(CARRY4(uVar22,uVar17) || CARRY4(uVar22 + uVar17,(uint)CARRY4(uVar19,uVar24))) +
          (uint)CARRY4(uVar12,(uint)(0xfffffffe < uVar8));
  local_50 = (short)(uVar18 >> 1) + 0x1fff + (ushort)(0x7fffffff < uVar18 << 0x1f);
  param_5 = local_50;
  if ((uVar8 != 0xffffffff || (uVar9 & 0xffff) != 0) || uVar12 + (0xfffffffe < uVar8) != 0) {
    local_48 = 0;
    local_40 = CONCAT22(local_40._2_2_,(((ushort)uVar9 ^ (ushort)uVar7) & 0x8000) + 1);
    local_44 = 0x80000000;
    local_58 = param_3;
    uStack_54 = param_4;
    FUN_0042084c((undefined8 *)&local_38,&local_58,&local_48);
    param_3 = local_38;
    param_4 = uStack_34;
    param_5 = local_30;
  }
LAB_0040ba5c:
  *param_1 = param_3;
  param_1[1] = param_4;
  *(ushort *)(param_1 + 2) = param_5;
  return;
}

