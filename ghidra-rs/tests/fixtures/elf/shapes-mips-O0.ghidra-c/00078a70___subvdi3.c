
/* WARNING: Removing unreachable block (ram,0x00078c88) */
/* WARNING: Removing unreachable block (ram,0x00078cac) */
/* WARNING: Removing unreachable block (ram,0x00078cb0) */
/* WARNING: Removing unreachable block (ram,0x00078cc4) */
/* WARNING: Removing unreachable block (ram,0x00078cc8) */
/* WARNING: Removing unreachable block (ram,0x00078cd0) */
/* WARNING: Removing unreachable block (ram,0x00078cd4) */
/* WARNING: Removing unreachable block (ram,0x00078cd8) */
/* WARNING: Removing unreachable block (ram,0x00078cdc) */
/* WARNING: Removing unreachable block (ram,0x00078ce0) */
/* WARNING: Removing unreachable block (ram,0x00078cf0) */
/* WARNING: Removing unreachable block (ram,0x00078cf4) */
/* WARNING: Removing unreachable block (ram,0x00078d10) */
/* WARNING: Removing unreachable block (ram,0x00078d34) */
/* WARNING: Removing unreachable block (ram,0x00078d38) */
/* WARNING: Removing unreachable block (ram,0x00078d40) */
/* WARNING: Removing unreachable block (ram,0x00078d48) */
/* WARNING: Removing unreachable block (ram,0x00078d4c) */
/* WARNING: Removing unreachable block (ram,0x00078d64) */
/* WARNING: Removing unreachable block (ram,0x00078da0) */
/* WARNING: Removing unreachable block (ram,0x00078c3c) */
/* WARNING: Removing unreachable block (ram,0x00078c64) */
/* WARNING: Removing unreachable block (ram,0x00078d8c) */

i64 __subvdi3(i64 a,i64 b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = (uint)((ulonglong)b >> 0x20);
                    /* Unresolved local var: i64 sum@[???] */
  uVar4 = (uint)((ulonglong)a >> 0x20);
  uVar2 = (uint)a;
  if (-1 < (int)(((uVar4 - uVar3) - (uint)(uVar2 < (uint)b) ^ uVar4) & (uVar3 ^ uVar4))) {
    return a - b;
  }
  trap(0);
  uVar1 = uVar2 - uVar4 ^ uVar2;
  if (-1 < (int)(uVar1 & (uVar4 ^ uVar2))) {
    return CONCAT44(uVar1,uVar2 - uVar4);
  }
  trap(0);
  uVar2 = (uint)((ulonglong)(a + b) >> 0x20);
  uVar1 = uVar2 ^ uVar4;
  if (-1 < (int)(uVar1 & (uVar2 ^ uVar3))) {
    return a + b;
  }
  trap(0);
  uVar2 = uVar4 + uVar1;
  uVar3 = uVar2 ^ uVar1;
  if (-1 < (int)(uVar3 & (uVar2 ^ uVar4))) {
    return CONCAT44(uVar3,uVar2);
  }
  trap(0);
  if (uVar1 == 0x80000000) {
    trap(0);
    return CONCAT44(-(uVar4 + 1),0x80000000);
  }
  return CONCAT44(uVar3,-uVar1);
}

