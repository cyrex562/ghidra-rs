
ulonglong FUN_140026410(ulonglong param_1)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  
  uVar4 = param_1 & 0x7fffffffffffffff;
  uVar3 = (uint)(uVar4 >> 0x20);
  if (uVar4 + 0xc0f0000000000000 < uVar4 + 0xbf10000000000000) {
    uVar2 = (short)(uVar3 >> 10) + 0x4000;
    uVar1 = (ushort)(uVar3 >> 10);
    if ((param_1 & 0x3ffffffffff) < 0x20000000001) {
      if ((param_1 & 0x3ffffffffff) == 0x20000000000) {
        uVar2 = uVar2 + (uVar1 & 1);
      }
    }
    else {
      uVar2 = uVar1 + 0x4001;
    }
  }
  else if (uVar4 < 0x7ff0000000000001) {
    uVar2 = 0x7c00;
    if (uVar3 >> 0x14 < 0x40f) {
      uVar3 = 0x3f1 - (uVar3 >> 0x14);
      if (uVar3 < 0x35) {
        uVar5 = (param_1 & 0xfffffffffffff) + 0x10000000000000;
        uVar6 = uVar5 >> ((byte)uVar3 & 0x3f);
        uVar3 = (uint)(uVar6 >> 0x20);
        uVar2 = (ushort)(uVar3 >> 10);
        uVar4 = uVar6 & 0x3ffffffffff |
                (ulonglong)(uVar5 << ((char)(uVar4 >> 0x34) + 0xfU & 0x3f) != 0);
        if (uVar4 < 0x20000000001) {
          if (uVar4 == 0x20000000000) {
            uVar2 = (ushort)(uVar3 >> 10);
            uVar2 = (uVar2 & 1) + uVar2;
          }
        }
        else {
          uVar2 = (short)(uVar3 >> 10) + 1;
        }
      }
      else {
        uVar2 = 0;
      }
    }
  }
  else {
    uVar2 = (ushort)(uVar3 >> 10) & 0x1ff | 0x7e00;
  }
  return param_1 & 0xffffffffffff0000 | (ulonglong)(uVar2 | (ushort)(param_1 >> 0x30) & 0x8000);
}

