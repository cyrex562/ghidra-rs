
compiler_rt_f128__struct_0_Abi__struct_1 *
__extendhftf2(compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr__,u16 a)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar4;
  ulonglong uVar3;
  int local_28 [10];
  
                    /* Unresolved local var: u128 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u128 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar4 = (uint)__return_storage_ptr__ & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = ((uint)__return_storage_ptr__ & 0x7fff) * 0x40 + 0x3ff00000;
  }
  else if (uVar4 < 0x7c00) {
    if (uVar4 == 0) {
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 scale@[???]
                       Unresolved local var: u32 resultExponent@[???] */
      uVar1 = LZCOUNT(((uint)__return_storage_ptr__ & 0x7fff) << 0x10) + 0x1bU & 0x1f;
      uVar3 = uVar1 + 0x66;
      uVar2 = (uint)(uVar3 >> 3) & 0xc;
      uVar4 = (uint)uVar3 & 0x1f;
      uVar4 = (*(int *)((int)local_28 + uVar2) << uVar4 |
              *(uint *)((int)local_28 + uVar2 + 4) >> (0x20 - uVar4 & 0x3f)) ^ 0x10000 |
              (0x3ff1 - (int)uVar1) * 0x10000;
    }
  }
  else {
    uVar4 = (int)__return_storage_ptr__ << 6 | 0x7fff0000;
  }
  return (compiler_rt_f128__struct_0_Abi__struct_1 *)
         (uVar4 | ((uint)__return_storage_ptr__ & 0x8000) << 0x10);
}

