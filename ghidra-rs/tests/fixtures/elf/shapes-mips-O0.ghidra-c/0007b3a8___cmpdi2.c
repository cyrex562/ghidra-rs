
i32 __cmpdi2(i64 a,i64 b)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  
  uVar4 = (uint)((ulonglong)b >> 0x20);
  uVar3 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: i32 cmp1@[???] */
  bVar1 = (int)uVar3 < (int)uVar4;
  if ((uVar3 ^ uVar4) == 0) {
    bVar1 = (uint)a < (uint)b;
  }
  bVar2 = (int)uVar4 < (int)uVar3;
  if ((uVar3 ^ uVar4) == 0) {
    bVar2 = (uint)b < (uint)a;
  }
  return ((uint)bVar2 - (uint)bVar1) + 1;
}

