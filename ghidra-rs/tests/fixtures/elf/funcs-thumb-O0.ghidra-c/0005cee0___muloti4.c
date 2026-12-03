
void __muloti4(i128 a,c_int *overflow)

{
  uint uVar1;
  int iVar2;
  longlong lVar3;
  longlong lVar4;
  longlong lVar5;
  longlong lVar6;
  longlong lVar7;
  longlong lVar8;
  undefined4 *puVar9;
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
  uint uVar21;
  uint uVar22;
  bool bVar23;
  bool bVar24;
  uint in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  uint in_stack_00000010;
  uint in_stack_00000014;
  undefined4 *in_stack_00000018;
  
  uVar18 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar11 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar9 = (undefined4 *)a;
  uVar22 = (uint)((ulonglong)in_stack_00000008 * ZEXT48(overflow));
  lVar3 = (ulonglong)in_stack_00000008 * (ulonglong)in_stack_00000004 +
          ((ulonglong)in_stack_00000008 * ZEXT48(overflow) >> 0x20);
  uVar15 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar5 = (ulonglong)in_stack_0000000c * ZEXT48(overflow);
  uVar12 = (uint)((ulonglong)lVar5 >> 0x20);
  uVar19 = (uint)(lVar3 + lVar5);
  uVar10 = (int)in_stack_00000004 >> 0x1f;
  lVar3 = (ulonglong)in_stack_0000000c * (ulonglong)in_stack_00000004 +
          (ulonglong)
          CONCAT14(CARRY4(uVar15,uVar12) ||
                   CARRY4(uVar15 + uVar12,(uint)CARRY4((uint)lVar5,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar5) >> 0x20));
  uVar15 = (uint)lVar3;
  uVar16 = (uint)((ulonglong)uVar10 * (ulonglong)in_stack_00000008);
  uVar13 = uVar15 + uVar16;
  lVar5 = (ulonglong)in_stack_00000008 * (ulonglong)uVar18 +
          ((ulonglong)in_stack_00000008 * (ulonglong)uVar11 >> 0x20);
  uVar17 = (uint)((ulonglong)lVar5 >> 0x20);
  lVar6 = (ulonglong)in_stack_0000000c * (ulonglong)uVar11;
  uVar12 = (uint)((ulonglong)lVar6 >> 0x20);
  lVar4 = (ulonglong)in_stack_0000000c * (ulonglong)uVar18 +
          (ulonglong)
          CONCAT14(CARRY4(uVar17,uVar12) ||
                   CARRY4(uVar17 + uVar12,(uint)CARRY4((uint)lVar6,(uint)lVar5)),
                   (int)((ulonglong)(lVar5 + lVar6) >> 0x20));
  uVar12 = (uint)((ulonglong)lVar4 >> 0x20);
  lVar7 = lVar4 + CONCAT44(uVar19,uVar22);
  bVar23 = CARRY4(uVar19,uVar12) || CARRY4(uVar19 + uVar12,(uint)CARRY4(uVar22,(uint)lVar4));
  uVar20 = (uint)((ulonglong)lVar7 >> 0x20);
  uVar17 = uVar13 + bVar23;
  uVar14 = (int)((ulonglong)lVar3 >> 0x20) +
           in_stack_0000000c * uVar10 +
           (int)((ulonglong)uVar10 * (ulonglong)in_stack_00000008 >> 0x20) + uVar16 +
           (uint)CARRY4(uVar15,uVar16) + (uint)CARRY4(uVar13,(uint)bVar23);
  uVar21 = (uint)((ulonglong)in_stack_00000010 * (ulonglong)uVar11);
  lVar3 = (ulonglong)in_stack_00000010 * (ulonglong)uVar18 +
          ((ulonglong)in_stack_00000010 * (ulonglong)uVar11 >> 0x20);
  uVar13 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)in_stack_00000014 * (ulonglong)uVar11;
  uVar16 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar15 = (uint)(lVar3 + lVar4);
  uVar12 = (int)in_stack_00000014 >> 0x1f;
  uVar22 = (uint)((ulonglong)uVar11 * (ulonglong)uVar12);
  lVar3 = (ulonglong)in_stack_00000014 * (ulonglong)uVar18 +
          (ulonglong)
          CONCAT14(CARRY4(uVar13,uVar16) ||
                   CARRY4(uVar13 + uVar16,(uint)CARRY4((uint)lVar4,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20));
  uVar16 = (uint)lVar3;
  uVar19 = uVar16 + uVar22;
  lVar8 = lVar7 + CONCAT44(uVar15,uVar21);
  bVar23 = CARRY4(uVar15,uVar20) || CARRY4(uVar15 + uVar20,(uint)CARRY4(uVar21,(uint)lVar7));
  uVar13 = uVar19 + bVar23;
  uVar16 = (int)((ulonglong)lVar3 >> 0x20) +
           uVar12 * uVar18 + (int)((ulonglong)uVar11 * (ulonglong)uVar12 >> 0x20) + uVar22 +
           (uint)CARRY4(uVar16,uVar22) + (uint)CARRY4(uVar19,(uint)bVar23);
  uVar20 = uVar17 + uVar13;
  uVar15 = (int)uVar14 >> 0x1f;
  bVar23 = CARRY4(uVar14,uVar16) || CARRY4(uVar14 + uVar16,(uint)CARRY4(uVar17,uVar13));
  uVar14 = uVar14 + uVar16 + (uint)CARRY4(uVar17,uVar13);
  uVar21 = uVar15 + uVar1 + (uint)bVar23;
  uVar1 = (int)uVar16 >> 0x1f;
  uVar17 = (uint)(ZEXT48(overflow) * (ulonglong)uVar12);
  uVar22 = (uint)((ulonglong)uVar10 * (ulonglong)in_stack_00000010);
  uVar18 = (uint)((ulonglong)in_stack_00000010 * ZEXT48(overflow));
  lVar3 = (ulonglong)in_stack_00000010 * (ulonglong)in_stack_00000004 +
          ((ulonglong)in_stack_00000010 * ZEXT48(overflow) >> 0x20);
  uVar19 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)in_stack_00000014 * ZEXT48(overflow);
  uVar13 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar16 = (uint)(lVar3 + lVar4);
  *in_stack_00000018 = 0;
  lVar3 = (ulonglong)in_stack_00000014 * (ulonglong)in_stack_00000004 +
          (ulonglong)
          CONCAT14(CARRY4(uVar19,uVar13) ||
                   CARRY4(uVar19 + uVar13,(uint)CARRY4((uint)lVar4,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20)) +
          CONCAT44(uVar12 * in_stack_00000004 + (int)(ZEXT48(overflow) * (ulonglong)uVar12 >> 0x20)
                   + uVar17 +
                   in_stack_00000014 * uVar10 +
                   (int)((ulonglong)uVar10 * (ulonglong)in_stack_00000010 >> 0x20) + uVar22 +
                   (uint)CARRY4(uVar17,uVar22),uVar17 + uVar22);
  uVar10 = (uint)lVar3;
  bVar24 = CARRY4(uVar16,uVar14) || CARRY4(uVar16 + uVar14,(uint)CARRY4(uVar18,uVar20));
  iVar2 = (int)(lVar8 >> 0x3f);
  if (((0x7fffffff < in_stack_00000004) &&
      ((in_stack_00000008 == 0 && in_stack_00000010 == 0) &&
       (in_stack_0000000c == 0 && in_stack_00000014 == 0x80000000))) ||
     ((uVar18 + uVar20 != iVar2 || uVar10 + uVar21 + (uint)bVar24 != iVar2) ||
      (uVar16 + uVar14 + (uint)CARRY4(uVar18,uVar20) != iVar2 ||
      (int)((ulonglong)lVar3 >> 0x20) +
      uVar15 + uVar1 + (uint)(CARRY4(uVar15,uVar1) || CARRY4(uVar15 + uVar1,(uint)bVar23)) +
      (uint)(CARRY4(uVar10,uVar21) || CARRY4(uVar10 + uVar21,(uint)bVar24)) != iVar2))) {
    *in_stack_00000018 = 1;
  }
  *puVar9 = (int)((ulonglong)in_stack_00000008 * (ulonglong)uVar11);
  puVar9[1] = (int)(lVar5 + lVar6);
  *(longlong *)(puVar9 + 2) = lVar8;
  return;
}

