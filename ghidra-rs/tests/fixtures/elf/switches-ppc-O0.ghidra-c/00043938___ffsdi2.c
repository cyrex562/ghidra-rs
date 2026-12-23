
/* WARNING: Removing unreachable block (ram,0x00043a74) */

i32 __ffsdi2(i64 a)

{
  ulonglong in_r3;
  uint uVar1;
  ulonglong in_r4;
  ulonglong uVar2;
  uint uVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: u64 x@[???]
                       Unresolved local var: i64 n@[???]
                       Unresolved local var: u64 mask@[???] */
  if (in_r4 == 0 && in_r3 == 0) {
    return 0;
  }
  if ((in_r4 & 0xffffffff) == 0) {
    uVar4 = 0;
    uVar3 = 0x21;
    in_r4 = in_r3;
  }
  else {
    uVar3 = 1;
    uVar4 = in_r3;
  }
  if ((in_r4 & 0xffff) == 0) {
    uVar3 = uVar3 | 0x10;
    uVar2 = (uVar4 & 0xffffffff) >> 0x10;
    in_r4 = (uVar4 & 0xffff) << 0x10 | (in_r4 & 0xffffffff) >> 0x10;
  }
  else {
    uVar2 = uVar4;
  }
  if ((in_r4 & 0xff) == 0) {
    uVar3 = uVar3 | 8;
    in_r4 = (uVar2 & 0xff) << 0x18 | (in_r4 & 0xffffffff) >> 8;
    uVar2 = (uVar2 & 0xffffffff) >> 8;
  }
  if ((in_r4 & 0xf) == 0) {
    uVar3 = uVar3 | 4;
    in_r4 = (uVar2 & 0xf) << 0x1c | (in_r4 & 0xffffffff) >> 4;
    uVar2 = (uVar2 & 0xffffffff) >> 4;
  }
  uVar1 = (uint)in_r4;
  if ((in_r4 & 3) == 0) {
    uVar3 = uVar3 + 2;
    uVar1 = (uint)((uVar2 & 3) << 0x1e) | (uint)((in_r4 & 0xffffffff) >> 2);
  }
  return (((~uVar1 & 1) + uVar3) - (uVar1 >> (~uVar1 & 1) & 1)) + 1;
}

