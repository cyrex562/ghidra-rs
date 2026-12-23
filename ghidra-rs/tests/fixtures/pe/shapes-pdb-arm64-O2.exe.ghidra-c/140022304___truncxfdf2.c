
double __truncxfdf2(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  uint in_w1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar1 = in_w1 & 0x7fff;
  uVar3 = (ulonglong)param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3c01 & 0xffff) < (uVar1 - 0x43ff & 0xffff)) {
    uVar2 = uVar3 >> 0xb | (ulonglong)in_w1 << 0x34;
    if (((ulonglong)param_1 & 0x7ff) < 0x401) {
      uVar2 = uVar2 + 0x4000000000000000;
      if (((ulonglong)param_1 & 0x7ff) == 0x400) {
        uVar2 = uVar2 + (uVar3 >> 0xb & 1);
      }
    }
    else {
      uVar2 = uVar2 + 0x4000000000000001;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar3 != 0)) {
    uVar2 = (ulonglong)param_1 >> 0xb | 0x7ff8000000000000;
  }
  else if (uVar1 < 0x43ff) {
    if (uVar1 < 0x3bc1) {
      uVar2 = 0;
    }
    else {
      uVar4 = uVar3 >> ((ulonglong)-in_w1 & 0x3f);
      uVar3 = uVar4 & 0x7ff | (ulonglong)(uVar3 << ((ulonglong)-in_w1 & 0x3f) != 0);
      uVar2 = uVar4 >> 0xb;
      if (uVar3 < 0x401) {
        if (uVar3 == 0x400) {
          uVar2 = (uVar4 >> 0xb & 1) + uVar2;
        }
      }
      else {
        uVar2 = uVar2 + 1;
      }
    }
  }
  else {
    uVar2 = 0x7ff0000000000000;
  }
  return (double)(uVar2 | (ulonglong)(in_w1 >> 0xf) << 0x3f);
}

