
void __divmodti4(i128 a,i128 *rem)

{
  bool bVar1;
  bool bVar2;
  longlong lVar3;
  longlong lVar4;
  undefined1 a_ [16];
  undefined1 b_ [16];
  uint *puVar5;
  uint uVar6;
  u128 *puVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint extraout_r1;
  i128 *piVar12;
  uint uVar13;
  uint uVar14;
  uint extraout_r2;
  uint uVar15;
  uint extraout_r3;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  uint uVar19;
  uint in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  uint in_stack_00000010;
  uint in_stack_00000014;
  int *in_stack_00000018;
  undefined4 in_stack_ffffffcc;
  __u128 in_stack_ffffffd0;
  
                    /* Unresolved local var: i128 d@[???] */
  uVar15 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar13 = SUB164((undefined1  [16])a >> 0x40,0);
  puVar5 = (uint *)a;
                    /* Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 s_b@[???]
                       Unresolved local var: i128 s@[???] */
  uVar8 = (int)in_stack_00000014 >> 0x1f;
  uVar6 = in_stack_00000008 ^ uVar8;
  uVar10 = in_stack_0000000c ^ uVar8;
  uVar17 = in_stack_00000010 ^ uVar8;
  bVar1 = uVar10 - uVar8 < (uint)(uVar8 <= uVar6);
  uVar9 = (int)in_stack_00000004 >> 0x1f;
  uVar11 = uVar15 ^ uVar9;
  bVar2 = uVar11 - uVar9 < (uint)(uVar9 <= (uVar13 ^ uVar9));
  uVar14 = (uint)rem ^ uVar9;
  a_._12_4_ = uVar10 - (uVar8 + (uVar8 > uVar6));
  a_._8_4_ = uVar6 - uVar8;
  a_._4_4_ = (in_stack_00000004 ^ uVar9) -
             (uVar9 + (uVar14 <= uVar9 && (uint)(uVar9 < uVar11 || bVar2) <= uVar14 - uVar9));
  a_._0_4_ = uVar14 - (uVar9 + (uVar9 >= uVar11 && !bVar2));
  b_._4_4_ = (in_stack_00000014 ^ uVar8) -
             (uVar8 + (uVar17 <= uVar8 && (uint)(uVar8 < uVar10 || bVar1) <= uVar17 - uVar8));
  b_._0_4_ = uVar17 - (uVar8 + (uVar8 >= uVar10 && !bVar1));
  b_._8_4_ = 0;
  b_._12_4_ = in_stack_ffffffcc;
  puVar7 = udivmod__func_189((u128 *)((uVar13 ^ uVar9) - uVar9),(u128)a_,(u128)b_,in_stack_ffffffd0)
  ;
  uVar14 = (int)(in_stack_00000014 ^ in_stack_00000004) >> 0x1f;
  uVar8 = (uint)puVar7 ^ uVar14;
  uVar6 = extraout_r1 ^ uVar14;
  uVar9 = uVar8 - uVar14;
  uVar10 = extraout_r2 ^ uVar14;
  bVar1 = uVar6 - uVar14 < (uint)(uVar14 <= uVar8);
  uVar8 = uVar6 - (uVar14 + (uVar14 > uVar8));
  uVar11 = uVar10 - (uVar14 + (uVar14 >= uVar6 && !bVar1));
  uVar6 = (extraout_r3 ^ uVar14) -
          (uVar14 + (uVar10 <= uVar14 && (uint)(uVar14 < uVar6 || bVar1) <= uVar10 - uVar14));
  uVar18 = (uint)((ulonglong)in_stack_00000008 * (ulonglong)uVar9);
  *puVar5 = uVar9;
  puVar5[1] = uVar8;
  puVar5[2] = uVar11;
  puVar5[3] = uVar6;
  lVar3 = (ulonglong)in_stack_00000008 * (ulonglong)uVar8 +
          ((ulonglong)in_stack_00000008 * (ulonglong)uVar9 >> 0x20);
  uVar16 = (uint)((ulonglong)lVar3 >> 0x20);
  lVar4 = (ulonglong)in_stack_0000000c * (ulonglong)uVar9;
  uVar14 = (uint)((ulonglong)lVar4 >> 0x20);
  uVar19 = (uint)(lVar3 + lVar4);
  uVar17 = (uint)((ulonglong)uVar11 * (ulonglong)in_stack_00000008);
  uVar10 = (uint)((ulonglong)uVar9 * (ulonglong)in_stack_00000010);
  lVar3 = (ulonglong)in_stack_0000000c * (ulonglong)uVar8 +
          (ulonglong)
          CONCAT14(CARRY4(uVar16,uVar14) ||
                   CARRY4(uVar16 + uVar14,(uint)CARRY4((uint)lVar4,(uint)lVar3)),
                   (int)((ulonglong)(lVar3 + lVar4) >> 0x20)) +
          CONCAT44(in_stack_00000014 * uVar9 +
                   in_stack_00000010 * uVar8 +
                   (int)((ulonglong)uVar9 * (ulonglong)in_stack_00000010 >> 0x20) +
                   in_stack_0000000c * uVar11 +
                   in_stack_00000008 * uVar6 +
                   (int)((ulonglong)uVar11 * (ulonglong)in_stack_00000008 >> 0x20) +
                   (uint)CARRY4(uVar10,uVar17),uVar10 + uVar17);
  piVar12 = (i128 *)lVar3;
  bVar1 = uVar15 - uVar19 < (uint)(uVar18 <= uVar13);
  *in_stack_00000018 = uVar13 - uVar18;
  in_stack_00000018[1] = uVar15 - (uVar19 + (uVar18 > uVar13));
  in_stack_00000018[2] = (int)rem - ((int)piVar12 + (uint)(uVar19 >= uVar15 && !bVar1));
  in_stack_00000018[3] =
       in_stack_00000004 -
       ((int)((ulonglong)lVar3 >> 0x20) +
       (uint)(rem <= piVar12 && (uint)(uVar19 < uVar15 || bVar1) <= (uint)((int)rem - (int)piVar12))
       );
  return;
}

