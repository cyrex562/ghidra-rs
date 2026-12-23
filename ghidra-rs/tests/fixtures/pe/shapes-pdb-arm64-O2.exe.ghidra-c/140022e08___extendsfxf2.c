
compiler_rt_f80__struct_2_Abi __extendsfxf2(float param_1)

{
  float fVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  compiler_rt_f80__struct_2_Abi cVar5;
  
  fVar1 = ABS(param_1);
  uVar3 = (ulonglong)(uint)fVar1;
  if ((int)fVar1 - 0x800000U >> 0x18 < 0x7f) {
    uVar2 = ((uint)fVar1 >> 0x17) + 0x3f80;
    uVar3 = uVar3 << 0x28 | 0x8000000000000000;
  }
  else if ((uint)fVar1 >> 0x17 < 0xff) {
    if (fVar1 == 0.0) {
      uVar3 = 0;
      uVar2 = 0;
    }
    else {
      uVar2 = (int)LZCOUNT(fVar1) + 0x38U & 0x3f;
      uVar3 = uVar3 << ((ulonglong)(uVar2 + 0x28) & 0x3f) | 0x8000000000000000;
      uVar2 = (uint)fVar1 >> (ulonglong)(0x17 - uVar2 & 0x1f) ^ 1 | 0x3f81 - uVar2;
    }
  }
  else {
    uVar3 = uVar3 << 0x28 | 0x8000000000000000;
    uVar2 = 0x7fff;
  }
  uVar4 = 0;
  if (0x7fffffff < (uint)param_1) {
    uVar4 = 0xffff8000;
  }
  cVar5._8_8_ = (ulonglong)(uVar2 | uVar4) & 0xffff;
  cVar5.mantissa = uVar3;
  return cVar5;
}

