
float __cdecl __truncdfsf2(double param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  double dVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  dVar4 = ABS(param_1);
  if ((longlong)dVar4 + 0xc7f0000000000000U < (longlong)dVar4 + 0xb810000000000000U) {
    uVar3 = SUB84(dVar4,0) & 0x1fffffff;
    uVar2 = (uint)((ulonglong)dVar4 >> 0x1d);
    if (uVar3 < 0x10000001) {
      uVar1 = uVar2 + 0x40000000;
      if (uVar3 == 0x10000000) {
        uVar1 = uVar1 + (uVar2 & 1);
      }
    }
    else {
      uVar1 = uVar2 + 0x40000001;
    }
  }
  else if ((ulonglong)dVar4 < 0x7ff0000000000001) {
    uVar1 = 0x7f800000;
    uVar2 = (uint)((ulonglong)dVar4 >> 0x34);
    if (uVar2 < 0x47f) {
      uVar2 = 0x381 - uVar2;
      uVar1 = 0;
      if (uVar2 < 0x35) {
        uVar5 = ((ulonglong)param_1 & 0xfffffffffffff) + 0x10000000000000;
        uVar6 = uVar5 >> ((byte)uVar2 & 0x3f);
        uVar2 = (uint)uVar6 & 0x1fffffff |
                (uint)(uVar5 << ((char)((ulonglong)dVar4 >> 0x34) - 1U & 0x3f) != 0);
        uVar1 = (uint)(uVar6 >> 0x1d);
        if (uVar2 < 0x10000001) {
          if (uVar2 == 0x10000000) {
            uVar1 = (uVar1 & 1) + uVar1;
          }
        }
        else {
          uVar1 = uVar1 + 1;
        }
      }
    }
  }
  else {
    uVar1 = (uint)((ulonglong)dVar4 >> 0x1d) & 0x3fffff | 0x7fc00000;
  }
  return (float)((uint)((ulonglong)param_1 >> 0x20) & 0x80000000 | uVar1);
}

