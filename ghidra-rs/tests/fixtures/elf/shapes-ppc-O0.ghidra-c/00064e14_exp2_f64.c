
/* WARNING: Unknown calling convention */

f64 exp2_f64(f64 x)

{
  ulonglong uVar1;
  ulonglong in_r4;
  f64 fVar2;
  f64 in_stack_ffffffd8;
  int iStack_1c;
  uint local_10;
  
                    /* Unresolved local var: u32 tblsiz@[???]
                       Unresolved local var: f64 redux@[???]
                       Unresolved local var: f64 P1@[???]
                       Unresolved local var: f64 P2@[???]
                       Unresolved local var: f64 P3@[???]
                       Unresolved local var: f64 P4@[???]
                       Unresolved local var: f64 P5@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u32 ix@[???]
                       Unresolved local var: u32 i_0@[???]
                       Unresolved local var: f64 uf@[???]
                       Unresolved local var: u32 k@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: i32 ik@[???]
                       Unresolved local var: f64 r@[???] */
  if (NAN((double)x)) {
    uVar1 = 0x10000;
    goto LAB_00064ff0;
  }
  local_10 = (uint)((ulonglong)x >> 0x20);
  in_r4 = (ulonglong)local_10 & 0x7fffffff;
  if (in_r4 < 0x408ff000) {
    if ((local_10 >> 0x14 & 0x7ff) < 0x3c9) {
      uVar1 = 0x10000;
      goto LAB_00064ff0;
    }
  }
  else {
    if ((-1 < (longlong)x) && (0x408fffff < in_r4)) {
      uVar1 = 0x10000;
      goto LAB_00064ff0;
    }
    in_r4 = (ulonglong)(local_10 >> 0x14) & 0x7ff;
    if (0x7fe < in_r4) {
      uVar1 = 0x10000;
      goto LAB_00064ff0;
    }
    if (((~local_10 & 0x80000000) == 0) &&
       (in_r4 = (ulonglong)(-1075.0 < (double)x) ^ 1, (in_r4 & ((ulonglong)NAN((double)x) ^ 1)) != 0
       )) {
      uVar1 = 0x10000;
      goto LAB_00064ff0;
    }
  }
  iStack_1c = SUB84((double)x + 26388279066624.0,0);
  fVar2 = ldexp__func_29(in_stack_ffffffd8,iStack_1c + 0x80 >> 8);
  uVar1 = (ulonglong)fVar2 >> 0x20;
  in_r4 = (ulonglong)fVar2 & 0xffffffff;
LAB_00064ff0:
  return (f64)CONCAT44((int)uVar1,(int)in_r4);
}

