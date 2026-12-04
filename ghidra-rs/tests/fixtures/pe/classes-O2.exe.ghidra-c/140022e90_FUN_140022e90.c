
ulonglong FUN_140022e90(ulonglong param_1)

{
  float fVar1;
  uint uVar2;
  uint uVar3;
  
  fVar1 = (float)param_1;
  uVar2 = (uint)(param_1 >> 0x17) & 0xff;
  if (uVar2 < 0x96) {
    if (uVar2 < 0x7f) {
      if ((int)fVar1 < 0) {
        return (ulonglong)
               (~-(uint)(fVar1 == 0.0) & 0xbf800000 | (uint)fVar1 & -(uint)(fVar1 == 0.0));
      }
      return 0;
    }
    uVar3 = -1 << (0x16U - (char)(param_1 >> 0x17) & 0x1f);
    uVar2 = ~uVar3;
    if ((uVar2 & (uint)fVar1) != 0) {
      return (ulonglong)(((int)fVar1 >> 0x1f & uVar2) + (int)fVar1 & uVar3);
    }
  }
  return param_1;
}

