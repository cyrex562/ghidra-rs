
i32 __ffsdi2(i64 a)

{
  ulonglong uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  
  iVar2 = (int)a;
  uVar1 = CONCAT44(iVar2,(int)((ulonglong)a >> 0x20));
                    /* Unresolved local var: i64 n@[???]
                       Unresolved local var: u64 mask@[???]
                       Unresolved local var: u64 x@[???] */
  if (a == 0) {
    return 0;
  }
  if (iVar2 == 0) {
    uVar1 = a;
  }
  uVar4 = 1;
  if (iVar2 == 0) {
    uVar4 = 0x21;
  }
  if ((uVar1 & 0xffff00000000) == 0) {
    uVar1 = CONCAT44((uint)(uVar1 >> 0x30) | (uint)uVar1 << 0x10,(uint)uVar1 >> 0x10);
    uVar4 = uVar4 | 0x10;
  }
  if ((uVar1 & 0xff00000000) == 0) {
    uVar1 = CONCAT44((uint)(uVar1 >> 0x28) | (uint)uVar1 << 0x18,(uint)uVar1 >> 8);
    uVar4 = uVar4 | 8;
  }
  if ((uVar1 & 0xf00000000) == 0) {
    uVar1 = CONCAT44((uint)(uVar1 >> 0x24) | (uint)uVar1 << 0x1c,(uint)uVar1 >> 4);
    uVar4 = uVar4 | 4;
  }
  uVar3 = (uint)(uVar1 >> 0x20);
  bVar5 = (uVar1 & 0x300000000) == 0;
  if (bVar5) {
    uVar3 = uVar3 >> 2 | (int)uVar1 << 0x1e;
  }
  if (bVar5) {
    uVar4 = uVar4 + 2;
  }
  return (((~uVar3 & 1) + uVar4) - (uVar3 >> (~uVar3 & 1) & 1)) + 1;
}

