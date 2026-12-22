
/* WARNING: Removing unreachable block (ram,0x004465d8) */
/* WARNING: Removing unreachable block (ram,0x004466b8) */

double FUN_004465d8(double param_1,double param_2,longlong param_3)

{
  longlong lVar1;
  uint uVar2;
  uint uVar4;
  ulonglong uVar3;
  double local_res7ef;
  
  if ((char)(NAN(param_1) * '\x03') == '\x03') {
    return param_2;
  }
  if (0x7fefffffffffffff < (ulonglong)ABS(param_1)) {
    return param_1;
  }
  lVar1 = (longlong)param_1 << 1;
  uVar3 = (ulonglong)ABS(param_1) >> 0x34;
  uVar4 = (uint)((ulonglong)ABS(param_1) >> 0x34);
  uVar2 = (uint)param_3;
  if (uVar3 == 0) {
    if (lVar1 == 0) {
      lVar1 = 0x40;
    }
    else {
      local_res7ef = param_1;
      __clzdi2();
    }
    uVar3 = 0xb - lVar1;
    uVar4 = (uint)uVar3;
  }
  if (uVar2 < 0x80000000) {
    if ((int)uVar2 <= 0x7fe - (int)uVar3) {
      if ((int)(uVar3 + param_3) < 1) {
        return (double)((longlong)param_1 << ((byte)param_3 & 0x3f) |
                       (ulonglong)param_1 & 0x8000000000000000);
      }
      if ((int)uVar3 < 1) {
        return (double)((longlong)param_1 << (1U - (char)uVar3 & 0x3f) & 0xfffffffffffffU |
                        uVar3 + param_3 << 0x34 | (ulonglong)param_1 & 0x8000000000000000);
      }
      return (double)((param_3 << 0x34) + (longlong)param_1);
    }
  }
  else {
    if (uVar2 + uVar4 != 0 && (int)-uVar4 <= (int)uVar2) {
      return (double)((longlong)param_1 - (-param_3 << 0x34));
    }
    if ((int)uVar2 < (int)(-0x34 - uVar4)) {
      return param_1;
    }
  }
  return (double)((ulonglong)param_1 & 0x8000000000000000);
}

