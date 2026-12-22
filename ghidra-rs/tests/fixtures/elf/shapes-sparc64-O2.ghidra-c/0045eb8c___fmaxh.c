
/* WARNING: Removing unreachable block (ram,0x0045eba8) */
/* WARNING: Removing unreachable block (ram,0x0045ebe0) */
/* WARNING: Removing unreachable block (ram,0x0045eb8c) */
/* WARNING: Removing unreachable block (ram,0x0045ebd4) */
/* WARNING: Removing unreachable block (ram,0x0045eb90) */

ulonglong __fmaxh(undefined8 param_1,ulonglong param_2,ulonglong param_3)

{
  ulonglong uVar1;
  float fVar2;
  float fVar3;
  
  fVar2 = (float)((ulonglong)param_1 >> 0x20);
  __gnu_h2f_ieee(param_2 & 0xffffffff);
  uVar1 = param_3;
  if ((char)(NAN(fVar2) * '\x03') != '\x03') {
    __gnu_h2f_ieee(param_3 & 0xffffffff);
    uVar1 = param_2;
    if ((char)(NAN(fVar2) * '\x03') != '\x03') {
      if ((int)((param_3 ^ param_2) << 0x10) >> 0x10 < 0) {
        if ((int)(param_2 << 0x10) >> 0x10 < 0) {
          uVar1 = param_3;
        }
      }
      else {
        __gnu_h2f_ieee(param_3 & 0xffffffff);
        fVar3 = fVar2;
        __gnu_h2f_ieee(param_2 & 0xffffffff);
        if ((char)((fVar3 < fVar2) + (fVar2 < fVar3) * '\x02' + (NAN(fVar3) || NAN(fVar2)) * '\x03')
            == '\x01') {
          uVar1 = param_3;
        }
      }
    }
  }
  return uVar1;
}

