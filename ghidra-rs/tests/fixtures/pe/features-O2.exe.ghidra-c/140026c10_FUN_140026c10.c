
ulonglong FUN_140026c10(ulonglong param_1)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  uint uVar5;
  
  uVar5 = (uint)param_1;
  uVar3 = uVar5 & 0x7fffffff;
  if (uVar3 + 0xc7800000 < uVar3 + 0xb8800000) {
    uVar1 = (ushort)(uVar3 >> 0xd);
    uVar4 = uVar1 + 0x4000;
    if ((uVar5 & 0x1fff) < 0x1001) {
      if ((uVar5 & 0x1fff) == 0x1000) {
        uVar4 = uVar4 + (uVar1 & 1);
      }
    }
    else {
      uVar4 = uVar1 + 0x4001;
    }
  }
  else if (uVar3 < 0x7f800001) {
    uVar4 = 0x7c00;
    if (uVar3 < 0x47800000) {
      uVar2 = 0x71 - (uVar3 >> 0x17);
      if (uVar2 < 0x18) {
        uVar5 = uVar5 & 0x7fffff | 0x800000;
        uVar2 = uVar5 >> ((byte)uVar2 & 0x1f);
        uVar4 = (ushort)(uVar2 >> 0xd);
        uVar3 = uVar2 & 0x1fff | (uint)(uVar5 << ((char)(uVar3 >> 0x17) + 0xfU & 0x1f) != 0);
        if (uVar3 < 0x1001) {
          if (uVar3 == 0x1000) {
            uVar4 = (uVar4 & 1) + uVar4;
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
  }
  else {
    uVar4 = (ushort)(uVar3 >> 0xd) & 0x1ff | 0x7e00;
  }
  return param_1 & 0xffffffffffff0000 | (ulonglong)(uVar4 | (ushort)(param_1 >> 0x10) & 0x8000);
}

