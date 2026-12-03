
void __umodti3(u128 a)

{
  undefined1 a_ [16];
  undefined1 b_ [16];
  undefined4 *puVar1;
  undefined8 in_stack_00000000;
  undefined4 in_stack_00000008;
  undefined4 in_stack_0000000c;
  undefined4 in_stack_00000010;
  undefined4 in_stack_00000014;
  undefined4 in_stack_ffffffd4;
  __u128 in_stack_ffffffd8;
  undefined4 uStack_24;
  undefined4 uStack_20;
  undefined4 uStack_1c;
  
                    /* Unresolved local var: u128 r@[???] */
  puVar1 = (undefined4 *)a;
  a_._12_4_ = in_stack_0000000c;
  a_._8_4_ = in_stack_00000008;
  a_._0_8_ = in_stack_00000000;
  b_._4_4_ = in_stack_00000014;
  b_._0_4_ = in_stack_00000010;
  b_._8_4_ = (int)register0x00000054 + -0x28;
  b_._12_4_ = in_stack_ffffffd4;
  udivmod__func_189(SUB164((undefined1  [16])a >> 0x40,0),(u128)a_,(u128)b_,in_stack_ffffffd8);
  *puVar1 = in_stack_ffffffd8;
  puVar1[1] = uStack_24;
  puVar1[2] = uStack_20;
  puVar1[3] = uStack_1c;
  return;
}

