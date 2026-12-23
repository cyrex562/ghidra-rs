
compiler_rt_f128__struct_0_Abi__struct_1 __extendsftf2(float param_1)

{
  uint uVar1;
  float fVar2;
  uint uVar3;
  ulonglong uVar4;
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar8;
  
  fVar2 = ABS(param_1);
  uVar7 = (ulonglong)(uint)fVar2;
  if ((int)fVar2 - 0x800000U >> 0x18 < 0x7f) {
    uVar6 = 0;
    uVar7 = uVar7 * 0x2000000 + 0x3f80000000000000;
  }
  else if ((uint)fVar2 >> 0x17 < 0xff) {
    if (fVar2 == 0.0) {
      uVar6 = 0;
      uVar7 = 0;
    }
    else {
      uVar3 = (int)LZCOUNT(fVar2) + 0x38U & 0x3f;
      uVar1 = uVar3 + 0x59;
      bVar5 = (uVar1 & 0x40) == 0;
      uVar7 = uVar7 << ((ulonglong)uVar1 & 0x3f);
      uVar4 = uVar7;
      if (bVar5) {
        uVar4 = (ulonglong)(((uint)fVar2 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
      }
      uVar6 = 0;
      if (bVar5) {
        uVar6 = uVar7;
      }
      uVar7 = uVar4 ^ 0x1000000000000 | (ulonglong)(0x3f81 - uVar3) << 0x30;
    }
  }
  else {
    uVar6 = 0;
    uVar7 = uVar7 << 0x19 | 0x7fff000000000000;
  }
  cVar8.hi = uVar7 | (ulonglong)((uint)param_1 & 0x80000000) << 0x20;
  cVar8.lo = uVar6;
  return cVar8;
}

