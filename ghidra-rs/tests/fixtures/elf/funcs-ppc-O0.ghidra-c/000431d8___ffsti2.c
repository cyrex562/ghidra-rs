
/* WARNING: Removing unreachable block (ram,0x00043394) */
/* WARNING: Removing unreachable block (ram,0x00043250) */

i32 __ffsti2(i128 *a)

{
  bool bVar1;
  bool bVar2;
  undefined4 in_register_00000018;
  ulonglong uVar3;
  ulonglong in_r4;
  ulonglong in_r5;
  ulonglong in_r6;
  uint uVar4;
  uint uVar5;
  
  uVar3 = CONCAT44(in_register_00000018,a);
                    /* Unresolved local var: u128 x@[???]
                       Unresolved local var: i128 n@[???]
                       Unresolved local var: u128 mask@[???] */
  if ((in_r6 == 0 && in_r4 == 0) && (in_r5 == 0 && uVar3 == 0)) {
    return 0;
  }
  bVar1 = in_r6 != 0;
  bVar2 = in_r5 != 0;
  uVar4 = 0x41;
  if (bVar1 || bVar2) {
    uVar4 = 1;
    if (!bVar1 && !bVar2) goto joined_r0x0004327c;
  }
  else if (!bVar1 && !bVar2) goto joined_r0x0004327c;
  uVar3 = in_r5;
joined_r0x0004327c:
  if (!bVar1 && !bVar2) {
    in_r6 = in_r4;
    in_r4 = 0;
  }
  if ((in_r6 & 0xffffffff) == 0) {
    uVar4 = uVar4 | 0x20;
    in_r6 = uVar3;
  }
  else {
    in_r4 = uVar3;
  }
  if ((in_r6 & 0xffff) == 0) {
    uVar4 = uVar4 | 0x10;
    in_r6 = (in_r4 & 0xffff) << 0x10 | (in_r6 & 0xffffffff) >> 0x10;
    in_r4 = (in_r4 & 0xffffffff) >> 0x10;
  }
  if ((in_r6 & 0xff) == 0) {
    uVar4 = uVar4 | 8;
    in_r6 = (in_r4 & 0xff) << 0x18 | (in_r6 & 0xffffffff) >> 8;
    in_r4 = (in_r4 & 0xffffffff) >> 8;
  }
  if ((in_r6 & 0xf) == 0) {
    uVar4 = uVar4 + 4;
    in_r6 = (in_r4 & 0xf) << 0x1c | (in_r6 & 0xffffffff) >> 4;
    in_r4 = (in_r4 & 0xffffffff) >> 4;
  }
  uVar5 = (uint)in_r6;
  if ((in_r6 & 3) == 0) {
    uVar4 = uVar4 + 2;
    uVar5 = (uint)((in_r4 & 3) << 0x1e) | (uint)((in_r6 & 0xffffffff) >> 2);
  }
  return (((~uVar5 & 1) + uVar4) - (uVar5 >> (~uVar5 & 1) & 1)) + 1;
}

