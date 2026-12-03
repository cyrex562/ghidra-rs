
void __udivmodti4(u128 a,__u128 maybe_rem)

{
  undefined1 a_ [16];
  undefined1 b_ [16];
  undefined4 *puVar1;
  u128 *puVar2;
  undefined4 extraout_r1;
  undefined4 extraout_r2;
  undefined4 extraout_r3;
  __u128 unaff_r4;
  undefined4 in_stack_00000004;
  undefined4 in_stack_00000008;
  undefined4 in_stack_0000000c;
  undefined4 in_stack_00000010;
  undefined4 in_stack_00000014;
  undefined4 in_stack_00000018;
  undefined4 in_stack_ffffffe4;
  
  puVar1 = (undefined4 *)a;
  a_._4_4_ = in_stack_00000004;
  a_._0_4_ = maybe_rem;
  a_._12_4_ = in_stack_0000000c;
  a_._8_4_ = in_stack_00000008;
  b_._4_4_ = in_stack_00000014;
  b_._0_4_ = in_stack_00000010;
  b_._8_4_ = in_stack_00000018;
  b_._12_4_ = in_stack_ffffffe4;
  puVar2 = udivmod__func_189(SUB164((undefined1  [16])a >> 0x40,0),(u128)a_,(u128)b_,unaff_r4);
  *puVar1 = puVar2;
  puVar1[1] = extraout_r1;
  puVar1[2] = extraout_r2;
  puVar1[3] = extraout_r3;
  return;
}

