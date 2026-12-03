
i64 __addvdi3(i64 a,i64 b)

{
  longlong lVar1;
  uint uVar2;
  
                    /* Unresolved local var: i64 sum@[???] */
  lVar1 = a + b;
  uVar2 = (uint)((ulonglong)lVar1 >> 0x20);
  if (((uVar2 ^ (uint)((ulonglong)a >> 0x20)) & (uVar2 ^ (uint)((ulonglong)b >> 0x20))) < 0x80000000
     ) {
    return lVar1;
  }
  software_udf(0xfdee,0x5d228);
  return lVar1;
}

