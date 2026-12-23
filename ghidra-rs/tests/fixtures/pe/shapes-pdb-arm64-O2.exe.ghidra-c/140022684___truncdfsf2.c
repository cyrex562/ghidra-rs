
float __truncdfsf2(double param_1)

{
  double dVar1;
  ulonglong uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  
  dVar1 = ABS(param_1);
  if ((longlong)dVar1 + 0xc7f0000000000000U < (longlong)dVar1 + 0xb810000000000000U) {
    uVar3 = (uint)((ulonglong)dVar1 >> 0x1d);
    uVar4 = uVar3 + 0x40000000;
    if (((ulonglong)param_1 & 0x1fffffff) == 0x10000000) {
      uVar4 = uVar3 + 0x40000000 + (uVar3 & 1);
    }
    uVar3 = uVar3 + 0x40000001;
    if (((ulonglong)param_1 & 0x1fffffff) < 0x10000001) {
      uVar3 = uVar4;
    }
  }
  else if ((ulonglong)dVar1 < 0x7ff0000000000001) {
    if ((ulonglong)dVar1 >> 0x34 < 0x47f) {
      uVar4 = (uint)((ulonglong)dVar1 >> 0x34);
      uVar3 = 0x381 - uVar4;
      if (uVar3 < 0x35) {
        uVar5 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
        uVar2 = uVar5 >> ((ulonglong)uVar3 & 0x3f);
        uVar5 = uVar2 & 0x1fffffff | (ulonglong)(uVar5 << ((ulonglong)(uVar4 - 1) & 0x3f) != 0);
        uVar3 = (uint)(uVar2 >> 0x1d);
        if (uVar5 < 0x10000001) {
          if (uVar5 == 0x10000000) {
            uVar3 = (uVar3 & 1) + uVar3;
          }
        }
        else {
          uVar3 = uVar3 + 1;
        }
      }
      else {
        uVar3 = 0;
      }
    }
    else {
      uVar3 = 0x7f800000;
    }
  }
  else {
    uVar3 = (uint)((ulonglong)dVar1 >> 0x1d) & 0x3fffff | 0x7fc00000;
  }
  return (float)(uVar3 | (uint)((ulonglong)param_1 >> 0x20) & 0x80000000);
}

