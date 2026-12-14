
i32 __lshrsi3(i32 a,i32 b)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i32,false) input@[DW_OP_reg4(a0)]
                       Unresolved local var: compiler_rt.HalveInt(i32,false) output@[???] */
  uVar1 = (uint)a >> 0x10;
  if (b < 0x10) {
    if (b == 0) {
      return a;
    }
    uVar2 = uVar1 << (-b & 0xfU) | (a & 0xffffU) >> (b & 0x1fU);
    uVar1 = (uVar1 >> (b & 0x1fU)) << 0x10;
  }
  else {
    uVar2 = uVar1 >> (b & 0xfU);
    uVar1 = 0;
  }
  return uVar1 | uVar2 & 0xffff;
}

