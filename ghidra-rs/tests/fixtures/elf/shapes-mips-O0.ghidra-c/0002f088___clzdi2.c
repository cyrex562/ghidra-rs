
i32 __clzdi2(i64 a)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  int iVar4;
  uint uVar5;
  int iVar6;
  
  uVar5 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u64 x@[???]
                       Unresolved local var: i64 n@[???]
                       Unresolved local var: u64 y@[???] */
  iVar6 = 0x20;
  if (uVar5 == 0) {
    iVar6 = 0x40;
  }
  else {
    a = (i64)uVar5;
  }
  iVar4 = iVar6 + -0x10;
  uVar1 = (ulonglong)a >> 0x10;
  if ((ulonglong)a >> 0x10 == 0) {
    iVar4 = iVar6;
    uVar1 = a;
  }
  iVar6 = iVar4 + -8;
  uVar2 = uVar1 >> 8;
  if (uVar1 >> 8 == 0) {
    iVar6 = iVar4;
    uVar2 = uVar1;
  }
  iVar4 = iVar6 + -4;
  uVar1 = uVar2 >> 4;
  if (uVar2 >> 4 == 0) {
    iVar4 = iVar6;
    uVar1 = uVar2;
  }
  uVar2 = uVar1 >> 2;
  uVar3 = uVar2;
  if (uVar2 == 0) {
    uVar3 = uVar1;
  }
  uVar1 = uVar3 >> 1;
  iVar6 = iVar4 + -2;
  if (uVar2 == 0) {
    iVar6 = iVar4;
  }
  iVar4 = (int)uVar3;
  if (uVar1 != 0) {
    iVar4 = (int)uVar1;
  }
  return (iVar6 - (uint)(uVar1 != 0)) - iVar4;
}

