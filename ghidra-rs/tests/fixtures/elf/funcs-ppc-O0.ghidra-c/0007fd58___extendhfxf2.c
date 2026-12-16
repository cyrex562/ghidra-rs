
compiler_rt_f80__struct_2_Abi *
__extendhfxf2(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,u16 a)

{
  uint uVar1;
  ulonglong uVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  ushort uVar6;
  
                    /* Unresolved local var: u16 a@[DW_OP_reg4(r4)]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u16 a_abs@[???] */
  uVar1 = a & 0x7fff;
  if ((uVar1 - 0x400 & 0xffff) < 0x7800) {
    uVar6 = (a >> 10 & 0x1f) + 0x3ff0;
    uVar4 = (uint)a << 0x15 | 0x80000000;
    iVar5 = 0;
  }
  else if (uVar1 < 0x7c00) {
    if ((a & 0x7fff) == 0) {
      uVar4 = 0;
      iVar5 = 0;
      uVar6 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      uVar2 = LZCOUNT((a & 0x7fff) << 0x10) + 0x1bU & 0x1f;
      iVar3 = (int)uVar2;
      uVar4 = iVar3 + 0x35U & 0x3f;
      iVar5 = uVar1 << uVar4;
      uVar4 = uVar1 >> (0x20 - uVar4 & 0x3f) | uVar1 << (uVar4 - 0x20 & 0x3f) | 0x80000000;
      uVar6 = (ushort)(uVar1 >> (10U - iVar3 & 0x3f)) ^ 1 | 0x3ff1U - (short)uVar2;
    }
  }
  else {
    iVar5 = 0;
    uVar4 = (uint)a << 0x15 | 0x80000000;
    uVar6 = 0x7fff;
  }
  *(uint *)&__return_storage_ptr__->mantissa = uVar4;
  *(int *)((int)&__return_storage_ptr__->mantissa + 4) = iVar5;
  __return_storage_ptr__->exponent = a & 0x8000 | uVar6 & 0x7fff;
  return __return_storage_ptr__;
}

