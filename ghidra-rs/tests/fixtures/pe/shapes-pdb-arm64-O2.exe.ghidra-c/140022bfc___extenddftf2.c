
compiler_rt_f128__struct_0_Abi__struct_1 __extenddftf2(double param_1)

{
  uint uVar1;
  bool bVar2;
  ulonglong uVar3;
  double dVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar7;
  
  dVar4 = ABS(param_1);
  if ((longlong)dVar4 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
    uVar3 = (longlong)param_1 << 0x3c;
    uVar5 = ((ulonglong)dVar4 >> 4) + 0x3c00000000000000;
  }
  else if ((ulonglong)dVar4 >> 0x34 < 0x7ff) {
    if (dVar4 == 0.0) {
      uVar3 = 0;
      uVar5 = 0;
    }
    else {
      uVar1 = (int)LZCOUNT(dVar4) + 0x31;
      bVar2 = (uVar1 & 0x40) == 0;
      uVar6 = (longlong)dVar4 << ((ulonglong)uVar1 & 0x3f);
      uVar5 = uVar6;
      if (bVar2) {
        uVar5 = ((ulonglong)dVar4 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
      }
      uVar3 = 0;
      if (bVar2) {
        uVar3 = uVar6;
      }
      uVar5 = uVar5 ^ 0x1000000000000 |
              (ulonglong)(0x3c01 - ((int)LZCOUNT(dVar4) + 0x75U & 0x7f)) << 0x30;
    }
  }
  else {
    uVar3 = (longlong)param_1 << 0x3c;
    uVar5 = (ulonglong)dVar4 >> 4 | 0x7fff000000000000;
  }
  cVar7.hi = uVar5 | (ulonglong)param_1 & 0x8000000000000000;
  cVar7.lo = uVar3;
  return cVar7;
}

