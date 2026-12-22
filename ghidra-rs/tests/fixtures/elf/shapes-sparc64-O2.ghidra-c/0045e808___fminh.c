
/* WARNING: Removing unreachable block (ram,0x0045e824) */
/* WARNING: Removing unreachable block (ram,0x0045e85c) */
/* WARNING: Removing unreachable block (ram,0x0045e808) */
/* WARNING: Removing unreachable block (ram,0x0045e850) */
/* WARNING: Removing unreachable block (ram,0x0045e80c) */

ulonglong __fminh(undefined8 param_1,ulonglong param_2,ulonglong param_3)

{
  float fVar1;
  float fVar2;
  
  fVar1 = (float)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2 & 0xffffffff);
  if ((char)(NAN(fVar1) * '\x03') != '\x03') {
    __gnu_h2f_ieee(param_3 & 0xffffffff);
    if ((char)(NAN(fVar1) * '\x03') == '\x03') {
      return param_2;
    }
    if ((int)((param_3 ^ param_2) << 0x10) >> 0x10 < 0) {
      if ((int)(param_2 << 0x10) >> 0x10 < 0) {
        param_3 = param_2;
      }
      return param_3;
    }
    __gnu_h2f_ieee(param_3 & 0xffffffff);
    fVar2 = fVar1;
    __gnu_h2f_ieee(param_2 & 0xffffffff);
    if ((char)((fVar2 < fVar1) + (fVar1 < fVar2) * '\x02' + (NAN(fVar2) || NAN(fVar1)) * '\x03') ==
        '\x01') {
      param_3 = param_2;
    }
  }
  return param_3;
}

