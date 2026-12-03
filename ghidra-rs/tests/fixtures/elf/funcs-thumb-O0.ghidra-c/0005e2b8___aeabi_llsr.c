
i64 __aeabi_llsr(i64 a,i32 b)

{
  uint uVar1;
  
  uVar1 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: compiler_rt.HalveInt(i64,false) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,false) output@[???] */
  if (0x1f < b) {
    return (i64)(uVar1 >> (b & 0x1fU));
  }
  if (b != 0) {
    a = CONCAT44(uVar1 >> (b & 0xffU),uVar1 << (-b & 0x1fU) | (uint)a >> (b & 0xffU));
  }
  return a;
}

