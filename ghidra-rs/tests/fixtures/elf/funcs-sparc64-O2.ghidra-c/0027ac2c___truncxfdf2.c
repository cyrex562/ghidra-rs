
/* WARNING: Removing unreachable block (ram,0x0027ac2c) */
/* WARNING: Removing unreachable block (ram,0x0027adc4) */

ulonglong __truncxfdf2(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  byte bVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar1 = (uint)param_2 & 0x7fff;
  uVar3 = param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3c01 & 0xffff) < (uVar1 - 0x43ff & 0xffff)) {
    uVar4 = param_2 << 0x34 | uVar3 >> 0xb;
    if ((param_1 & 0x7ff) < 0x401) {
      uVar4 = uVar4 + 0x4000000000000000;
      if ((param_1 & 0x7ff) == 0x400) {
        uVar4 = uVar4 + (uVar3 >> 0xb & 1);
      }
    }
    else {
      uVar4 = uVar4 + 0x4000000000000001;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar3 != 0)) {
    uVar4 = param_1 >> 0xb | 0x7ff8000000000000;
  }
  else if (uVar1 < 0x43ff) {
    uVar4 = 0;
    if (0x3bc0 < uVar1) {
      bVar2 = -(char)param_2 & 0x3f;
      uVar4 = uVar3 >> bVar2;
      uVar3 = uVar4 & 0x7ff | (ulonglong)(uVar3 << bVar2 != 0);
      uVar4 = uVar4 >> 0xb;
      if (uVar3 < 0x401) {
        if (uVar3 == 0x400) {
          uVar4 = (uVar4 & 1) + uVar4;
        }
      }
      else {
        uVar4 = uVar4 + 1;
      }
    }
  }
  else {
    uVar4 = 0x7ff0000000000000;
  }
  return uVar4 | (param_2 & 0x8000) << 0x30;
}

