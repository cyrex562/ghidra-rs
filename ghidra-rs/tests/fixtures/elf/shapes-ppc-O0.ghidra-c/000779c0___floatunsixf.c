
compiler_rt_f80__struct_2_Abi *
__floatunsixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,u32 a)

{
  u16 uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    uVar1 = 0;
    uVar2 = 0;
  }
  else {
    uVar2 = (uint)LZCOUNT(a);
    uVar1 = ((ushort)LZCOUNT(a) ^ 0x1f) + (short)((a >> 1) >> (~uVar2 & 0x1f)) + 0x3fff;
    uVar2 = a << (uVar2 & 0x1f) | 0x80000000;
  }
  *(uint *)&__return_storage_ptr__->mantissa = uVar2;
  __return_storage_ptr__->exponent = uVar1;
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = 0;
  return __return_storage_ptr__;
}

