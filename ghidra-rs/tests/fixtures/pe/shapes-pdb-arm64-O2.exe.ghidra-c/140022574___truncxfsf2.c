
float __truncxfsf2(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint in_w1;
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  
  uVar1 = in_w1 & 0x7fff;
  uVar2 = (ulonglong)param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3f81 & 0xffff) < (uVar1 - 0x407f & 0xffff)) {
    uVar4 = (uint)(uVar2 >> 0x28);
    uVar1 = uVar4 | in_w1 << 0x17;
    if (((ulonglong)param_1 & 0xffffffffff) < 0x8000000001) {
      uVar1 = uVar1 + 0x40000000;
      if (((ulonglong)param_1 & 0xffffffffff) == 0x8000000000) {
        uVar1 = uVar1 + (uVar4 & 1);
      }
    }
    else {
      uVar1 = uVar1 + 0x40000001;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar2 != 0)) {
    uVar1 = (uint)((ulonglong)param_1 >> 0x28) | 0x7fc00000;
  }
  else if (uVar1 < 0x407f) {
    if (uVar1 < 0x3f41) {
      uVar1 = 0;
    }
    else {
      uVar3 = uVar2 >> ((ulonglong)-in_w1 & 0x3f);
      uVar4 = (uint)(uVar3 >> 0x20);
      uVar1 = uVar4 >> 8;
      uVar2 = uVar3 & 0xffffffffff | (ulonglong)(uVar2 << ((ulonglong)-in_w1 & 0x3f) != 0);
      if (uVar2 < 0x8000000001) {
        if (uVar2 == 0x8000000000) {
          uVar1 = (uVar4 >> 8 & 1) + (uVar4 >> 8);
        }
      }
      else {
        uVar1 = (uVar4 >> 8) + 1;
      }
    }
  }
  else {
    uVar1 = 0x7f800000;
  }
  return (float)(uVar1 | (in_w1 >> 0xf) << 0x1f);
}

