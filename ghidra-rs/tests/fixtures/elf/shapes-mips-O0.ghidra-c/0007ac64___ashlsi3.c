
i32 __ashlsi3(i32 a,i32 b)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i32,false) input@[DW_OP_reg4(a0)]
                       Unresolved local var: compiler_rt.HalveInt(i32,false) output@[???] */
  if (b < 0x10) {
    if (b == 0) {
      return a;
    }
    uVar1 = (a & 0xffffU) >> (-b & 0xfU) | ((uint)a >> 0x10) << (b & 0x1fU);
    uVar2 = a << (b & 0x1fU) & 0xffff;
  }
  else {
    uVar2 = 0;
    uVar1 = a << (b & 0xfU);
  }
  return uVar1 << 0x10 | uVar2;
}

