
i64 __aeabi_lasr(i64 a,i32 b)

{
  int iVar1;
  
  iVar1 = (int)((ulonglong)a >> 0x20);
                    /* Unresolved local var: compiler_rt.HalveInt(i64,true) input@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,true) output@[???] */
  if (0x1f < b) {
    return CONCAT44(iVar1 >> 0x1f,iVar1 >> (b & 0x1fU));
  }
  if (b != 0) {
    a = CONCAT44(iVar1 >> (b & 0xffU),iVar1 << (-b & 0x1fU) | (uint)a >> (b & 0xffU));
  }
  return a;
}

