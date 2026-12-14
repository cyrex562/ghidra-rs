
i64 __ashrdi3(i64 a,i32 b)

{
  int iVar1;
  
  iVar1 = (int)((ulonglong)a >> 0x20);
                    /* Unresolved local var: compiler_rt.HalveInt(i64,true) output@[???]
                       Unresolved local var: compiler_rt.HalveInt(i64,true) input@[???] */
  if (b < 0x20) {
    if (b != 0) {
      a = CONCAT44(iVar1 >> (b & 0x1fU),iVar1 << (-b & 0x1fU) | (uint)a >> (b & 0x1fU));
    }
  }
  else {
    a = CONCAT44(iVar1 >> 0x1f,iVar1 >> (b & 0x1fU));
  }
  return a;
}

