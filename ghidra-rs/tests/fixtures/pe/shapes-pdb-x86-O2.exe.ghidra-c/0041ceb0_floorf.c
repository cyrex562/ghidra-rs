
float __cdecl floorf(float param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar1 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    if (uVar1 < 0x7f) {
      if ((int)param_1 < 0) {
        return (float)(~-(uint)(param_1 == 0.0) & 0xbf800000 |
                      (uint)param_1 & -(uint)(param_1 == 0.0));
      }
      return 0.0;
    }
    uVar2 = -1 << (0x16U - (char)((uint)param_1 >> 0x17) & 0x1f);
    uVar1 = ~uVar2;
    if ((uVar1 & (uint)param_1) != 0) {
      return (float)(((int)param_1 >> 0x1f & uVar1) + (int)param_1 & uVar2);
    }
  }
  return param_1;
}

