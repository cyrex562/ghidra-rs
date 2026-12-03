
i32 __clzdi2(i64 a)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  
  uVar1 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 x@[???]
                       Unresolved local var: i64 n@[???]
                       Unresolved local var: u64 y@[???] */
  if (uVar1 != 0) {
    a = (i64)uVar1;
  }
  uVar2 = (uint)((ulonglong)a >> 0x20);
  iVar3 = 0x20;
  if (uVar1 == 0) {
    iVar3 = 0x40;
  }
  if ((ulonglong)a >> 0x10 != 0) {
    uVar2 = uVar2 >> 0x10;
    a = CONCAT44(uVar2,(int)((ulonglong)a >> 0x10));
    iVar3 = iVar3 + -0x10;
  }
  uVar1 = (uint)((ulonglong)a >> 0x20);
  if ((ulonglong)a >> 8 != 0) {
    uVar1 = uVar2 >> 8;
    a = CONCAT44(uVar1,(int)((ulonglong)a >> 8));
    iVar3 = iVar3 + -8;
  }
  uVar2 = (uint)((ulonglong)a >> 0x20);
  if ((ulonglong)a >> 4 != 0) {
    uVar2 = uVar1 >> 4;
    a = CONCAT44(uVar2,(int)((ulonglong)a >> 4));
    iVar3 = iVar3 + -4;
  }
  if ((ulonglong)a >> 2 != 0) {
    a = CONCAT44(uVar2 >> 2,(int)((ulonglong)a >> 2));
    iVar3 = iVar3 + -2;
  }
  uVar1 = (uint)((byte)((ulonglong)a >> 0x20) & 1) << 0x1f | (uint)a >> 1;
  uVar2 = (uint)a;
  if (uVar1 != 0 || (uint)((ulonglong)a >> 0x21) != 0) {
    iVar3 = iVar3 + -1;
    uVar2 = uVar1;
  }
  return iVar3 - uVar2;
}

