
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

i32 __negvsi2(i32 a)

{
                    /* Unresolved local var: u32 N@[???]
                       Unresolved local var: i32 min@[???] */
  if (a == -0x80000000) {
    trap(0);
    return -0x80000000;
  }
  return -a;
}

