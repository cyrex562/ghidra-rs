
float2 __truncdfhf2(double param_1)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  double dVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  
  dVar5 = ABS(param_1);
  uVar3 = (uint)((ulonglong)dVar5 >> 0x20);
  if ((longlong)dVar5 + 0xc0f0000000000000U < (longlong)dVar5 + 0xbf10000000000000U) {
    uVar1 = (short)(uVar3 >> 10) + 0x4000;
    if (((ulonglong)param_1 & 0x3ffffffffff) == 0x20000000000) {
      uVar1 = uVar1 + ((ushort)(uVar3 >> 10) & 1);
    }
    uVar4 = (short)(uVar3 >> 10) + 0x4001;
    if (((ulonglong)param_1 & 0x3ffffffffff) < 0x20000000001) {
      uVar4 = uVar1;
    }
  }
  else if ((ulonglong)dVar5 < 0x7ff0000000000001) {
    if ((ulonglong)dVar5 >> 0x34 < 0x40f) {
      uVar2 = 0x3f1 - (uVar3 >> 0x14);
      if (uVar2 < 0x35) {
        uVar7 = (ulonglong)param_1 & 0xfffffffffffff | 0x10000000000000;
        uVar6 = uVar7 >> ((ulonglong)uVar2 & 0x3f);
        uVar7 = uVar6 & 0x3ffffffffff |
                (ulonglong)(uVar7 << ((ulonglong)((uVar3 >> 0x14) + 0xf) & 0x3f) != 0);
        uVar3 = (uint)(uVar6 >> 0x20);
        uVar4 = (ushort)(uVar3 >> 10);
        if (uVar7 < 0x20000000001) {
          if (uVar7 == 0x20000000000) {
            uVar4 = ((ushort)(uVar3 >> 10) & 1) + uVar4;
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
      else {
        uVar4 = 0;
      }
    }
    else {
      uVar4 = 0x7c00;
    }
  }
  else {
    uVar4 = (ushort)(uVar3 >> 10) & 0x1ff | 0x7e00;
  }
  return (float2)(uVar4 | (ushort)((ulonglong)param_1 >> 0x30) & 0x8000);
}

