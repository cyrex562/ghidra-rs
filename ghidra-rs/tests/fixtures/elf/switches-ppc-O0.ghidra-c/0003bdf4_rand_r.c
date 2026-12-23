
c_int rand_r(c_uint *seed)

{
  ulonglong uVar1;
  int iVar2;
  uint uVar3;
  ulonglong uVar4;
  
                    /* Unresolved local var: Random.SplitMix64 mix@[???] */
                    /* Unresolved local var: u64 z@[???] */
  uVar4 = (ulonglong)*seed + 0x7f4a7c15;
  uVar3 = (0xffffffff80b583ea < (ulonglong)*seed) + 0x9e3779b9;
  uVar1 = (((ulonglong)uVar3 & 0x3fffffff) << 2 | (uVar4 & 0xffffffff) >> 0x1e) ^ uVar4;
  *seed = (c_uint)uVar4;
  iVar2 = (int)uVar1;
  uVar1 = ((uVar1 & 0xffffffff) * 0x1ce4e5b9 >> 0x20) + (longlong)iVar2 * -0x40a7b893 +
          (longlong)(int)(uVar3 ^ 2) * 0x1ce4e5b9;
  uVar3 = iVar2 * 0x1ce4e5b9;
  uVar3 = ((uint)((uVar1 & 0xffffffff) << 5) | uVar3 >> 0x1b) ^ uVar3;
  return (c_int)((((ulonglong)uVar3 * 0x133111eb >> 0x20) + (longlong)(int)uVar3 * -0x6b2fb645 +
                  (longlong)(int)((uint)((uVar1 & 0xffffffff) >> 0x1b) ^ (uint)uVar1) * 0x133111eb &
                 0xffffffff) >> 1);
}

