
c_long __unorddf2(f64 a,f64 b)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  
                    /* Unresolved local var: u64 bAbs@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 infRep@[???]
                       Unresolved local var: u64 aAbs@[???] */
  uVar1 = (uint)((ulonglong)b >> 0x20) & 0x7fffffff;
  bVar2 = 0x7ff00000 < uVar1;
  if (uVar1 == 0x7ff00000) {
    bVar2 = SUB84(b,0) != 0;
  }
  uVar1 = (uint)((ulonglong)a >> 0x20) & 0x7fffffff;
  bVar3 = 0x7ff00000 < uVar1;
  if (uVar1 == 0x7ff00000) {
    bVar3 = SUB84(a,0) != 0;
  }
  return (uint)(byte)(bVar3 | bVar2);
}

