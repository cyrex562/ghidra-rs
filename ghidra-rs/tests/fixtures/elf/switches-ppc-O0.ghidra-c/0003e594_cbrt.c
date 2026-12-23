
/* WARNING: Unknown calling convention */

f64 cbrt(f64 x)

{
  ulonglong uVar1;
  uint uVar2;
  double dVar3;
  double dVar4;
  int local_28;
  uint local_18;
  uint local_10;
  
                    /* Unresolved local var: u32 B1@[???]
                       Unresolved local var: u32 B2@[???]
                       Unresolved local var: f64 P0@[???]
                       Unresolved local var: f64 P1@[???]
                       Unresolved local var: f64 P2@[???]
                       Unresolved local var: f64 P3@[???]
                       Unresolved local var: f64 P4@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u32 hx@[???]
                       Unresolved local var: f64 t@[???]
                       Unresolved local var: f64 r@[???]
                       Unresolved local var: f64 s@[???]
                       Unresolved local var: f64 q@[???]
                       Unresolved local var: f64 w@[???] */
  local_10 = (uint)((ulonglong)x >> 0x20);
  uVar1 = (ulonglong)(local_10 >> 0x14) & 0x7ff;
  local_18 = local_10;
  if (0x7fe < uVar1) {
LAB_0003e5b8:
    return (f64)CONCAT44(local_18,(int)uVar1);
  }
  uVar1 = (ulonglong)local_10 & 0x7fffffff;
  if (((ulonglong)x & 0x7ff0000000000000) == 0) {
    local_18 = (uint)((ulonglong)((double)x * 18014398509481984.0) >> 0x20);
    uVar1 = (ulonglong)local_18 & 0x7fffffff;
    if (((ulonglong)((double)x * 18014398509481984.0) & 0x7fffffff00000000) == 0) goto LAB_0003e5b8;
    uVar2 = 0x297f0000;
  }
  else {
    uVar2 = 0x2a9f0000;
  }
  dVar3 = (double)((ulonglong)((int)(uVar1 / 3) + (uVar2 | 0x7893) | local_18 & 0x80000000) << 0x20)
  ;
  dVar4 = dVar3 * dVar3 * (dVar3 / (double)x);
  dVar3 = (dVar4 * dVar4 * dVar4 * (dVar4 * 0.14599619288661245 + -0.758397934778766) +
          dVar4 * (dVar4 * 1.6214297201053545 + -1.8849797954337717) + 1.87595182427177) * dVar3;
  local_28 = (int)((ulonglong)dVar3 >> 0x20);
  return (f64)CONCAT44(local_28 + (uint)(0x7fffffff < ((ulonglong)dVar3 & 0xc0000000)),0x80000000);
}

