
compiler_rt_f80__struct_2_Abi *
__floatsixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,i32 a)

{
  uint uVar1;
  u16 uVar2;
  uint uVar3;
  
                    /* Unresolved local var: u80 sign_bit@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    uVar2 = 0;
    uVar3 = 0;
  }
  else {
    uVar1 = (a ^ a >> 0x1f) - (a >> 0x1f);
    uVar3 = (uint)LZCOUNT(uVar1);
    uVar2 = ((ushort)LZCOUNT(uVar1) ^ 0x1f) + (short)((uVar1 >> 1) >> (~uVar3 & 0x1f)) + 0x3fff |
            (ushort)((uint)a >> 0x10) & 0x8000;
    uVar3 = uVar1 << (uVar3 & 0x1f) | 0x80000000;
  }
  *(uint *)&__return_storage_ptr__->mantissa = uVar3;
  __return_storage_ptr__->exponent = uVar2;
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = 0;
  return __return_storage_ptr__;
}

