
void FUN_0042a2a6(undefined4 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10,
                 undefined4 *param_11)

{
  uint uVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint uVar20;
  bool bVar21;
  bool bVar22;
  
  uVar19 = (uint)((ulonglong)param_5 * (ulonglong)param_7);
  lVar4 = (ulonglong)param_6 * (ulonglong)param_7 +
          ((ulonglong)param_5 * (ulonglong)param_7 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar3 = (ulonglong)param_5 * (ulonglong)param_8;
  uVar10 = (uint)((ulonglong)lVar3 >> 0x20);
  uVar16 = (uint)(lVar4 + lVar3);
  uVar9 = (int)param_6 >> 0x1f;
  lVar4 = (ulonglong)param_6 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar10,uVar13) ||
                   CARRY4(uVar10 + uVar13,(uint)CARRY4((uint)lVar3,(uint)lVar4)),
                   (int)((ulonglong)(lVar4 + lVar3) >> 0x20));
  uVar13 = (uint)lVar4;
  uVar14 = (uint)((ulonglong)param_7 * (ulonglong)uVar9);
  uVar11 = uVar13 + uVar14;
  lVar5 = (ulonglong)param_4 * (ulonglong)param_7 +
          ((ulonglong)param_3 * (ulonglong)param_7 >> 0x20);
  uVar15 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar3 = (ulonglong)param_3 * (ulonglong)param_8;
  uVar10 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar6 = (ulonglong)param_4 * (ulonglong)param_8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar10,uVar15) ||
                   CARRY4(uVar10 + uVar15,(uint)CARRY4((uint)lVar3,(uint)lVar5)),
                   (int)((ulonglong)(lVar5 + lVar3) >> 0x20));
  uVar10 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar7 = lVar6 + CONCAT44(uVar16,uVar19);
  bVar21 = CARRY4(uVar16,uVar10) || CARRY4(uVar16 + uVar10,(uint)CARRY4((uint)lVar6,uVar19));
  uVar17 = (uint)((ulonglong)lVar7 >> 0x20);
  uVar15 = uVar11 + bVar21;
  uVar12 = (int)((ulonglong)lVar4 >> 0x20) +
           param_8 * uVar9 + (int)((ulonglong)param_7 * (ulonglong)uVar9 >> 0x20) + uVar14 +
           (uint)CARRY4(uVar13,uVar14) + (uint)CARRY4(uVar11,(uint)bVar21);
  uVar18 = (uint)((ulonglong)param_3 * (ulonglong)param_9);
  lVar6 = (ulonglong)param_4 * (ulonglong)param_9 +
          ((ulonglong)param_3 * (ulonglong)param_9 >> 0x20);
  uVar11 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar4 = (ulonglong)param_3 * (ulonglong)param_10;
  uVar14 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar13 = (uint)(lVar6 + lVar4);
  uVar10 = (int)param_10 >> 0x1f;
  uVar19 = (uint)((ulonglong)uVar10 * (ulonglong)param_3);
  lVar4 = (ulonglong)param_4 * (ulonglong)param_10 +
          (ulonglong)
          CONCAT14(CARRY4(uVar11,uVar14) ||
                   CARRY4(uVar11 + uVar14,(uint)CARRY4((uint)lVar4,(uint)lVar6)),
                   (int)((ulonglong)(lVar6 + lVar4) >> 0x20));
  uVar14 = (uint)lVar4;
  uVar16 = uVar14 + uVar19;
  lVar8 = lVar7 + CONCAT44(uVar13,uVar18);
  bVar21 = CARRY4(uVar13,uVar17) || CARRY4(uVar13 + uVar17,(uint)CARRY4((uint)lVar7,uVar18));
  uVar11 = uVar16 + bVar21;
  uVar14 = (int)((ulonglong)lVar4 >> 0x20) +
           uVar10 * param_4 + (int)((ulonglong)uVar10 * (ulonglong)param_3 >> 0x20) + uVar19 +
           (uint)CARRY4(uVar14,uVar19) + (uint)CARRY4(uVar16,(uint)bVar21);
  uVar18 = uVar15 + uVar11;
  uVar13 = (int)uVar12 >> 0x1f;
  bVar21 = CARRY4(uVar12,uVar14) || CARRY4(uVar12 + uVar14,(uint)CARRY4(uVar15,uVar11));
  uVar12 = uVar12 + uVar14 + CARRY4(uVar15,uVar11);
  uVar20 = uVar13 + uVar1 + bVar21;
  uVar1 = (int)uVar14 >> 0x1f;
  uVar15 = (uint)((ulonglong)uVar10 * (ulonglong)param_5);
  uVar19 = (uint)((ulonglong)param_9 * (ulonglong)uVar9);
  uVar17 = (uint)((ulonglong)param_5 * (ulonglong)param_9);
  lVar6 = (ulonglong)param_6 * (ulonglong)param_9 +
          ((ulonglong)param_5 * (ulonglong)param_9 >> 0x20);
  uVar16 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar4 = (ulonglong)param_5 * (ulonglong)param_10;
  uVar11 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar14 = (uint)(lVar6 + lVar4);
  *param_11 = 0;
  lVar4 = (ulonglong)param_6 * (ulonglong)param_10 +
          (ulonglong)
          CONCAT14(CARRY4(uVar11,uVar16) ||
                   CARRY4(uVar11 + uVar16,(uint)CARRY4((uint)lVar4,(uint)lVar6)),
                   (int)((ulonglong)(lVar6 + lVar4) >> 0x20)) +
          CONCAT44(uVar10 * param_6 + (int)((ulonglong)uVar10 * (ulonglong)param_5 >> 0x20) + uVar15
                   + param_10 * uVar9 +
                     (int)((ulonglong)param_9 * (ulonglong)uVar9 >> 0x20) + uVar19 +
                   (uint)CARRY4(uVar15,uVar19),uVar15 + uVar19);
  uVar9 = (uint)lVar4;
  bVar22 = CARRY4(uVar14,uVar12) || CARRY4(uVar14 + uVar12,(uint)CARRY4(uVar17,uVar18));
  iVar2 = (int)(lVar8 >> 0x3f);
  if (((0x7fffffff < param_6) &&
      ((param_7 == 0 && param_9 == 0) && (param_10 == 0x80000000 && param_8 == 0))) ||
     ((uVar9 + uVar20 + bVar22 != iVar2 || uVar17 + uVar18 != iVar2) ||
      ((int)((ulonglong)lVar4 >> 0x20) +
       uVar13 + uVar1 + (CARRY4(uVar13,uVar1) || CARRY4(uVar13 + uVar1,(uint)bVar21)) +
       (uint)(CARRY4(uVar9,uVar20) || CARRY4(uVar9 + uVar20,(uint)bVar22)) != iVar2 ||
      uVar14 + uVar12 + CARRY4(uVar17,uVar18) != iVar2))) {
    *param_11 = 1;
  }
  *param_1 = (int)((ulonglong)param_3 * (ulonglong)param_7);
  param_1[1] = (int)(lVar5 + lVar3);
  *(longlong *)(param_1 + 2) = lVar8;
  return;
}

