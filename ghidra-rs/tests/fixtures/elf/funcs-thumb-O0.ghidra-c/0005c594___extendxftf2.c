
void __extendxftf2(compiler_rt_f80__struct_2_Abi a)

{
  undefined4 *puVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint in_stack_00000000;
  
  uVar2 = a._12_4_;
  uVar3 = a._8_4_;
  puVar1 = (undefined4 *)a.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u128 abs_result@[???] */
  uVar5 = in_stack_00000000 & 0x7fff;
  if (uVar5 == 0 && (uVar3 == 0 && uVar2 == 0)) {
    iVar4 = 0;
    uVar6 = 0;
    uVar2 = 0;
  }
  else if (uVar5 == 0x7fff) {
    uVar6 = uVar3 >> 0xf | uVar2 << 0x11;
    uVar2 = uVar2 >> 0xf | 0x7fff0000;
    iVar4 = uVar3 << 0x11;
  }
  else {
    uVar6 = uVar3 >> 0xf | uVar2 << 0x11;
    if ((int)uVar2 < 0) {
      iVar4 = uVar3 << 0x11;
      uVar2 = uVar5 << 0x10 | (uVar2 & 0x7fff8000) >> 0xf;
    }
    else {
      iVar4 = uVar3 << 0x11;
      uVar2 = uVar2 >> 0xf;
    }
  }
  *puVar1 = 0;
  puVar1[1] = iVar4;
  puVar1[2] = uVar6;
  puVar1[3] = uVar2 | (in_stack_00000000 & 0x8000) << 0x10;
  return;
}

