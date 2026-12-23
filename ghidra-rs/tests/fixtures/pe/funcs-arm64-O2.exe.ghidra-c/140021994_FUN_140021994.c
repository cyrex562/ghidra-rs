
undefined1  [16] FUN_140021994(ulonglong param_1,uint param_2)

{
  uint uVar1;
  undefined1 auVar2 [16];
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  
  uVar1 = param_2 & 0x7fff;
  uVar4 = param_1 & 0x7fffffffffffffff;
  if ((uVar1 - 0x3c01 & 0xffff) < (uVar1 - 0x43ff & 0xffff)) {
    uVar3 = uVar4 >> 0xb | (ulonglong)param_2 << 0x34;
    if ((param_1 & 0x7ff) < 0x401) {
      uVar3 = uVar3 + 0x4000000000000000;
      if ((param_1 & 0x7ff) == 0x400) {
        uVar3 = uVar3 + (uVar4 >> 0xb & 1);
      }
    }
    else {
      uVar3 = uVar3 + 0x4000000000000001;
    }
  }
  else if ((uVar1 == 0x7fff) && (uVar4 != 0)) {
    uVar3 = param_1 >> 0xb | 0x7ff8000000000000;
  }
  else if (uVar1 < 0x43ff) {
    if (uVar1 < 0x3bc1) {
      uVar3 = 0;
    }
    else {
      uVar5 = uVar4 >> ((ulonglong)-param_2 & 0x3f);
      uVar4 = uVar5 & 0x7ff | (ulonglong)(uVar4 << ((ulonglong)-param_2 & 0x3f) != 0);
      uVar3 = uVar5 >> 0xb;
      if (uVar4 < 0x401) {
        if (uVar4 == 0x400) {
          uVar3 = (uVar5 >> 0xb & 1) + uVar3;
        }
      }
      else {
        uVar3 = uVar3 + 1;
      }
    }
  }
  else {
    uVar3 = 0x7ff0000000000000;
  }
  auVar2._8_8_ = 0;
  auVar2._0_8_ = uVar3 | (ulonglong)(param_2 >> 0xf) << 0x3f;
  return auVar2;
}

