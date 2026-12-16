
/* WARNING: Type propagation algorithm not settling */

i32 __clzdi2(i64 a)

{
  ulonglong in_r3;
  ulonglong uVar1;
  int iVar2;
  ulonglong in_r4;
  int iVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
                    /* Unresolved local var: u64 x@[???]
                       Unresolved local var: i64 n@[???]
                       Unresolved local var: u64 y@[???] */
  if ((in_r3 & 0xffffffff) == 0) {
    iVar3 = 0x40;
    uVar5 = in_r3;
  }
  else {
    iVar3 = 0x20;
    uVar5 = 0;
    in_r4 = in_r3;
  }
  uVar6 = (uVar5 & 0xffff) << 0x10 | (in_r4 & 0xffffffff) >> 0x10;
  uVar4 = (uVar5 & 0xffffffff) >> 0x10;
  if (uVar6 != 0 || uVar4 != 0) {
    iVar3 = iVar3 + -0x10;
    uVar5 = uVar4;
    in_r4 = uVar6;
  }
  uVar6 = (uVar5 & 0xff) << 0x18 | (in_r4 & 0xffffffff) >> 8;
  uVar4 = (uVar5 & 0xffffffff) >> 8;
  if (uVar6 != 0 || uVar4 != 0) {
    iVar3 = iVar3 + -8;
    uVar5 = uVar4;
    in_r4 = uVar6;
  }
  uVar6 = (uVar5 & 0xf) << 0x1c | (in_r4 & 0xffffffff) >> 4;
  uVar4 = (uVar5 & 0xffffffff) >> 4;
  if (uVar6 != 0 || uVar4 != 0) {
    iVar3 = iVar3 + -4;
    uVar5 = uVar4;
    in_r4 = uVar6;
  }
  uVar6 = (uVar5 & 3) << 0x1e | (in_r4 & 0xffffffff) >> 2;
  uVar4 = (uVar5 & 0xffffffff) >> 2;
  if (uVar6 == 0 && uVar4 == 0) {
    uVar4 = uVar5;
    uVar6 = in_r4;
  }
  else {
    iVar3 = iVar3 + -2;
  }
  uVar1 = (uVar4 & 1) << 0x1f | (uVar6 & 0xffffffff) >> 1;
  uVar5 = (uVar4 & 0xffffffff) >> 1;
  iVar2 = (int)uVar1;
  if (uVar1 == 0 && uVar5 == 0) {
    iVar2 = (int)uVar6;
  }
  return (iVar3 + ((uVar1 == 0 && uVar5 == 0) - 1)) - iVar2;
}

