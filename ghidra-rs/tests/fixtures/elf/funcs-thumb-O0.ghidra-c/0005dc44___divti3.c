
void __divti3(i128 a)

{
  bool bVar1;
  bool bVar2;
  undefined1 a_ [16];
  undefined1 b_ [16];
  int *piVar3;
  uint uVar4;
  uint uVar5;
  u128 *puVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint extraout_r1;
  uint uVar10;
  uint extraout_r2;
  uint extraout_r3;
  __u128 unaff_r4;
  uint uVar11;
  uint uVar12;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  uint in_stack_00000010;
  uint in_stack_00000014;
  undefined4 in_stack_ffffffdc;
  
  piVar3 = (int *)a;
                    /* Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 an@[???]
                       Unresolved local var: i128 s_b@[???]
                       Unresolved local var: i128 s@[???] */
  uVar7 = (int)in_stack_00000014 >> 0x1f;
  uVar8 = in_stack_00000008 ^ uVar7;
  uVar4 = in_stack_0000000c ^ uVar7;
  bVar1 = uVar4 - uVar7 < (uint)(uVar7 <= uVar8);
  uVar11 = in_stack_00000010 ^ uVar7;
  uVar10 = (int)in_stack_00000004 >> 0x1f;
  uVar5 = SUB164((undefined1  [16])a >> 0x40,0) ^ uVar10;
  uVar9 = SUB164((undefined1  [16])a >> 0x60,0) ^ uVar10;
  uVar12 = in_stack_00000000 ^ uVar10;
  bVar2 = uVar9 - uVar10 < (uint)(uVar10 <= uVar5);
  a_._12_4_ = uVar4 - (uVar7 + (uVar7 > uVar8));
  a_._8_4_ = uVar8 - uVar7;
  a_._4_4_ = (in_stack_00000004 ^ uVar10) -
             (uVar10 + (uVar12 <= uVar10 && (uint)(uVar10 < uVar9 || bVar2) <= uVar12 - uVar10));
  a_._0_4_ = uVar12 - (uVar10 + (uVar10 >= uVar9 && !bVar2));
  b_._4_4_ = (in_stack_00000014 ^ uVar7) -
             (uVar7 + (uVar11 <= uVar7 && (uint)(uVar7 < uVar4 || bVar1) <= uVar11 - uVar7));
  b_._0_4_ = uVar11 - (uVar7 + (uVar7 >= uVar4 && !bVar1));
  b_._8_4_ = 0;
  b_._12_4_ = in_stack_ffffffdc;
  puVar6 = udivmod__func_189((u128 *)(uVar5 - uVar10),(u128)a_,(u128)b_,unaff_r4);
  uVar5 = (int)(in_stack_00000014 ^ in_stack_00000004) >> 0x1f;
  uVar7 = (uint)puVar6 ^ uVar5;
  uVar10 = extraout_r1 ^ uVar5;
  uVar4 = extraout_r2 ^ uVar5;
  bVar1 = uVar10 - uVar5 < (uint)(uVar5 <= uVar7);
  *piVar3 = uVar7 - uVar5;
  piVar3[1] = uVar10 - (uVar5 + (uVar5 > uVar7));
  piVar3[2] = uVar4 - (uVar5 + (uVar5 >= uVar10 && !bVar1));
  piVar3[3] = (extraout_r3 ^ uVar5) -
              (uVar5 + (uVar4 <= uVar5 && (uint)(uVar5 < uVar10 || bVar1) <= uVar4 - uVar5));
  return;
}

