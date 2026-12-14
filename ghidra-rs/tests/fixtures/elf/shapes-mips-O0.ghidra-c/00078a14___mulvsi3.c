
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
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

i32 __mulvsi3(i32 a,i32 b)

{
  uint uVar1;
  uint uVar2;
  uint in_a2;
  uint in_a3;
  
                    /* Unresolved local var: c_int overflow@[???]
                       Unresolved local var: i32 sum@[???] */
  if (((-1 < a) || (b != -0x80000000)) &&
     ((int)((ulonglong)((longlong)a * (longlong)b) >> 0x20) == a * b >> 0x1f)) {
    return a * b;
  }
  trap(0);
  if (-1 < (int)(((b - in_a3) - (uint)((uint)a < in_a2) ^ b) & (in_a3 ^ b))) {
    return a - in_a2;
  }
  trap(0);
  if (-1 < ((a - b ^ a) & (b ^ a))) {
    return a - b;
  }
  trap(0);
  uVar1 = in_a3 + b + (uint)(in_a2 + a < in_a2);
  uVar2 = uVar1 ^ b;
  if (-1 < (int)(uVar2 & (uVar1 ^ in_a3))) {
    return in_a2 + a;
  }
  trap(0);
  uVar1 = b + uVar2;
  if (-1 < (int)((uVar1 ^ uVar2) & (uVar1 ^ b))) {
    return uVar1;
  }
  trap(0);
  if (uVar2 == 0x80000000) {
    trap(0);
    return -0x80000000;
  }
  return -uVar2;
}

