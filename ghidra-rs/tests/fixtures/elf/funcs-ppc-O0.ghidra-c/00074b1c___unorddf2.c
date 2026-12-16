
/* WARNING: Unknown calling convention */

c_long __unorddf2(f64 a,f64 b)

{
  bool bVar1;
  bool bVar2;
  uint local_18;
  int iStack_14;
  uint local_10;
  int iStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
  iStack_c = SUB84(a,0);
                    /* Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 infRep@[???] */
  local_18 = (uint)((ulonglong)b >> 0x20);
  bVar1 = iStack_c != 0;
  if ((local_10 & 0x7fffffff) != 0x7ff00000) {
    bVar1 = 0x7ff00000 < (local_10 & 0x7fffffff);
  }
  iStack_14 = SUB84(b,0);
  bVar2 = iStack_14 != 0;
  if ((local_18 & 0x7fffffff) != 0x7ff00000) {
    bVar2 = 0x7ff00000 < (local_18 & 0x7fffffff);
  }
  return (c_long)(byte)(bVar1 | bVar2);
}

