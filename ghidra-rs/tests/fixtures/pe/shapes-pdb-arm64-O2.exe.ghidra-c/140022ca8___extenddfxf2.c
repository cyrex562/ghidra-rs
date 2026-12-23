
compiler_rt_f80__struct_2_Abi __extenddfxf2(double param_1)

{
  ulonglong uVar1;
  uint uVar2;
  double dVar3;
  uint uVar4;
  compiler_rt_f80__struct_2_Abi cVar5;
  
  dVar3 = ABS(param_1);
  if ((longlong)dVar3 + 0xfff0000000000000U >> 0x35 < 0x3ff) {
    uVar2 = (uint)((ulonglong)dVar3 >> 0x34) + 0x3c00;
    uVar1 = (longlong)param_1 << 0xb | 0x8000000000000000;
  }
  else if ((ulonglong)dVar3 >> 0x34 < 0x7ff) {
    if (dVar3 == 0.0) {
      uVar1 = 0;
      uVar2 = 0;
    }
    else {
      uVar2 = (int)LZCOUNT(dVar3) + 0x75U & 0x7f;
      uVar1 = (longlong)dVar3 << ((ulonglong)(uVar2 + 0xb) & 0x3f) | 0x8000000000000000;
      uVar2 = (uint)((ulonglong)dVar3 >> ((ulonglong)(0x34 - uVar2) & 0x3f)) ^ 1 | 0x3c01 - uVar2;
    }
  }
  else {
    uVar1 = (longlong)param_1 << 0xb | 0x8000000000000000;
    uVar2 = 0x7fff;
  }
  uVar4 = 0;
  if (0x7fffffffffffffff < (ulonglong)param_1) {
    uVar4 = 0xffff8000;
  }
  cVar5._8_8_ = (ulonglong)(uVar2 | uVar4) & 0xffff;
  cVar5.mantissa = uVar1;
  return cVar5;
}

