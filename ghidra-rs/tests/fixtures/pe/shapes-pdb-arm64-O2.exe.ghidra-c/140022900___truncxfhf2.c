
float2 __truncxfhf2(compiler_rt_f80__struct_2_Abi *param_1)

{
  uint uVar1;
  ushort uVar2;
  uint in_w1;
  ushort uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar1 = in_w1 & 0x7fff;
  uVar4 = (ulonglong)param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3ff1 & 0xffff) < (uVar1 - 0x400f & 0xffff)) {
    uVar2 = (ushort)(uVar4 >> 0x30);
    uVar3 = uVar2 >> 5 | (ushort)(in_w1 << 10);
    if (((ulonglong)param_1 & 0x1fffffffffffff) < 0x10000000000001) {
      uVar3 = uVar3 + 0x4000;
      if (((ulonglong)param_1 & 0x1fffffffffffff) == 0x10000000000000) {
        uVar3 = uVar3 + (uVar2 >> 5 & 1);
      }
    }
    else {
      uVar3 = uVar3 + 0x4001;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar4 != 0)) {
    uVar3 = (ushort)((ulonglong)param_1 >> 0x35) | 0x7e00;
  }
  else if (uVar1 < 0x400f) {
    if (uVar1 < 0x3fb1) {
      uVar3 = 0;
    }
    else {
      uVar5 = uVar4 >> ((ulonglong)(0x30 - in_w1) & 0x3f);
      uVar4 = uVar5 & 0x1fffffffffffff |
              (ulonglong)(uVar4 << ((ulonglong)(0x30 - in_w1) & 0x3f) != 0);
      uVar2 = (ushort)(uVar5 >> 0x30);
      uVar3 = uVar2 >> 5;
      if (uVar4 < 0x10000000000001) {
        if (uVar4 == 0x10000000000000) {
          uVar3 = (uVar2 >> 5 & 1) + (uVar2 >> 5);
        }
      }
      else {
        uVar3 = (uVar2 >> 5) + 1;
      }
    }
  }
  else {
    uVar3 = 0x7c00;
  }
  return (float2)(uVar3 | (ushort)in_w1 & 0x8000);
}

