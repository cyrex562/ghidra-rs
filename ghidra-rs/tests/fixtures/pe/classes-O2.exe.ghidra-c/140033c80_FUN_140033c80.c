
longlong FUN_140033c80(void)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  longlong lVar4;
  ushort in_XMM0_Wa;
  
  uVar3 = in_XMM0_Wa & 0x7fff;
  if ((uVar3 - 0x400 & 0xffff) < 0x7800) {
    lVar4 = 0;
  }
  else if (uVar3 < 0x7c00) {
    uVar2 = (ushort)uVar3;
    if (uVar2 == 0) {
      lVar4 = 0;
    }
    else {
      uVar1 = 0xf;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar2 = ((uVar1 ^ 0xf) + 0x1b & 0x1f) + 0x66;
      lVar4 = (ulonglong)uVar3 << ((byte)uVar2 & 0x3f);
      if ((uVar2 & 0x40) != 0) {
        lVar4 = 0;
      }
    }
  }
  else {
    lVar4 = 0;
  }
  return lVar4;
}

