
/* WARNING: Removing unreachable block (ram,0x00078cac) */
/* WARNING: Removing unreachable block (ram,0x00078da0) */
/* WARNING: Removing unreachable block (ram,0x00078d40) */

i64 __negvdi2(i64 a)

{
  int in_a2;
  int in_a3;
  
                    /* Unresolved local var: u64 N@[???]
                       Unresolved local var: i64 min@[???] */
  if (a != -0x8000000000000000) {
    return CONCAT44(-((int)((ulonglong)a >> 0x20) + (uint)((int)a != 0)),-(int)a);
  }
  trap(0);
  if (in_a3 < 0) {
    in_a3 = -(in_a3 + (uint)(in_a2 != 0) + (uint)(in_a2 == 0));
  }
  if (in_a3 < 0) {
    trap(0);
    trap(0);
    return 0x100000000;
  }
  return -0x8000000000000000;
}

