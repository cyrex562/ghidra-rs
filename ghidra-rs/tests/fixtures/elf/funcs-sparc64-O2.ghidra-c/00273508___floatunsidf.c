
/* WARNING: Removing unreachable block (ram,0x00273508) */
/* WARNING: Removing unreachable block (ram,0x00273518) */
/* WARNING: Removing unreachable block (ram,0x00273584) */

ulonglong __floatunsidf(ulonglong param_1)

{
  ulonglong uVar1;
  
  if ((int)param_1 == 0) {
    fzerod();
    return param_1;
  }
  uVar1 = 0;
  __clzdi2();
  return ((uVar1 ^ 0x1f) << 0x34) +
         ((param_1 & 0xffffffff) << (0x34U - (char)(uVar1 ^ 0x1f) & 0x3f) ^ 0x10000000000000) +
         0x3ff0000000000000;
}

