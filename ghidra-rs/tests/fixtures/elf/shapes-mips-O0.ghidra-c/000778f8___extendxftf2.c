
void __extendxftf2(compiler_rt_f80__struct_2_Abi a)

{
  int iVar1;
  undefined4 *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  ushort in_stack_00000010;
  
  uVar4 = a._12_4_;
  uVar3 = a._8_4_;
  puVar2 = (undefined4 *)a.mantissa;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u128 abs_result@[???] */
  if (((in_stack_00000010 & 0x7fff) == 0) && (uVar3 == 0 && uVar4 == 0)) {
    iVar1 = 0;
    uVar3 = 0;
    uVar5 = 0;
  }
  else if ((in_stack_00000010 & 0x7fff) == 0x7fff) {
    uVar5 = uVar4 >> 0xf | 0x7fff0000;
    iVar1 = uVar3 << 0x11;
    uVar3 = uVar3 >> 0xf | uVar4 << 0x11;
  }
  else if ((int)uVar4 < 0) {
    iVar1 = uVar3 << 0x11;
    uVar3 = uVar3 >> 0xf | uVar4 << 0x11;
    uVar5 = (uint)(in_stack_00000010 & 0x7fff) << 0x10 | (uVar4 & 0x7fff8000) >> 0xf;
  }
  else {
    iVar1 = uVar3 << 0x11;
    uVar5 = uVar4 >> 0xf;
    uVar3 = uVar3 >> 0xf | uVar4 << 0x11;
  }
  puVar2[1] = iVar1;
  puVar2[2] = uVar3;
  puVar2[3] = uVar5 | (uint)(in_stack_00000010 & 0x8000) << 0x10;
  *puVar2 = 0;
  return;
}

