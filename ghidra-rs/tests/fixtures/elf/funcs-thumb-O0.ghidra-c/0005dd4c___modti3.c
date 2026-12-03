
void __modti3(i128 a)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  undefined1 a_ [16];
  undefined1 b_ [16];
  int *piVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint in_stack_00000008;
  uint in_stack_0000000c;
  uint in_stack_00000010;
  uint in_stack_00000014;
  undefined4 in_stack_ffffffcc;
  __u128 in_stack_ffffffd0;
  undefined4 uStack_2c;
  uint uStack_28;
  uint uStack_24;
  
  piVar4 = (int *)a;
                    /* Unresolved local var: u128 r@[???]
                       Unresolved local var: i128 bn@[???]
                       Unresolved local var: i128 an@[???] */
  uVar7 = (int)in_stack_00000014 >> 0x1f;
  uVar9 = in_stack_00000008 ^ uVar7;
  uVar5 = in_stack_0000000c ^ uVar7;
  bVar2 = uVar5 - uVar7 < (uint)(uVar7 <= uVar9);
  uVar10 = in_stack_00000010 ^ uVar7;
  uVar1 = (int)in_stack_00000004 >> 0x1f;
  uVar6 = SUB164((undefined1  [16])a >> 0x40,0) ^ uVar1;
  uVar8 = SUB164((undefined1  [16])a >> 0x60,0) ^ uVar1;
  uVar11 = in_stack_00000000 ^ uVar1;
  bVar3 = uVar8 - uVar1 < (uint)(uVar1 <= uVar6);
  a_._12_4_ = uVar5 - (uVar7 + (uVar7 > uVar9));
  a_._8_4_ = uVar9 - uVar7;
  a_._4_4_ = (in_stack_00000004 ^ uVar1) -
             (uVar1 + (uVar11 <= uVar1 && (uint)(uVar1 < uVar8 || bVar3) <= uVar11 - uVar1));
  a_._0_4_ = uVar11 - (uVar1 + (uVar1 >= uVar8 && !bVar3));
  b_._4_4_ = (in_stack_00000014 ^ uVar7) -
             (uVar7 + (uVar10 <= uVar7 && (uint)(uVar7 < uVar5 || bVar2) <= uVar10 - uVar7));
  b_._0_4_ = uVar10 - (uVar7 + (uVar7 >= uVar5 && !bVar2));
  b_._8_4_ = (int)register0x00000054 + -0x30;
  b_._12_4_ = in_stack_ffffffcc;
  udivmod__func_189((u128 *)(uVar6 - uVar1),(u128)a_,(u128)b_,in_stack_ffffffd0);
  uVar5 = uStack_2c ^ uVar1;
  uVar7 = (uint)in_stack_ffffffd0 ^ uVar1;
  uVar6 = uStack_28 ^ uVar1;
  bVar2 = uVar5 - uVar1 < (uint)(uVar1 <= uVar7);
  *piVar4 = uVar7 - uVar1;
  piVar4[1] = uVar5 - (uVar1 + (uVar1 > uVar7));
  piVar4[2] = uVar6 - (uVar1 + (uVar1 >= uVar5 && !bVar2));
  piVar4[3] = (uStack_24 ^ uVar1) -
              (uVar1 + (uVar6 <= uVar1 && (uint)(uVar1 < uVar5 || bVar2) <= uVar6 - uVar1));
  return;
}

