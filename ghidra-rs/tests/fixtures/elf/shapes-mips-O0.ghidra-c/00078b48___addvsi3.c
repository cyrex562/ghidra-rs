
/* WARNING: Removing unreachable block (ram,0x00078c88) */
/* WARNING: Removing unreachable block (ram,0x00078cac) */
/* WARNING: Removing unreachable block (ram,0x00078cb0) */
/* WARNING: Removing unreachable block (ram,0x00078cc4) */
/* WARNING: Removing unreachable block (ram,0x00078cc8) */
/* WARNING: Removing unreachable block (ram,0x00078d10) */
/* WARNING: Removing unreachable block (ram,0x00078d34) */
/* WARNING: Removing unreachable block (ram,0x00078d38) */
/* WARNING: Removing unreachable block (ram,0x00078d64) */
/* WARNING: Removing unreachable block (ram,0x00078da0) */
/* WARNING: Removing unreachable block (ram,0x00078d40) */
/* WARNING: Removing unreachable block (ram,0x00078d48) */
/* WARNING: Removing unreachable block (ram,0x00078d4c) */
/* WARNING: Removing unreachable block (ram,0x00078cd0) */
/* WARNING: Removing unreachable block (ram,0x00078cd4) */
/* WARNING: Removing unreachable block (ram,0x00078cd8) */
/* WARNING: Removing unreachable block (ram,0x00078cdc) */
/* WARNING: Removing unreachable block (ram,0x00078cf4) */
/* WARNING: Removing unreachable block (ram,0x00078c3c) */
/* WARNING: Removing unreachable block (ram,0x00078c64) */
/* WARNING: Removing unreachable block (ram,0x00078d8c) */

i32 __addvsi3(i32 a,i32 b)

{
  uint uVar1;
  
                    /* Unresolved local var: i32 sum@[???] */
  uVar1 = b + a;
  if (-1 < (int)((uVar1 ^ a) & (uVar1 ^ b))) {
    return uVar1;
  }
  trap(0);
  if (a == -0x80000000) {
    trap(0);
    return -0x80000000;
  }
  return -a;
}

