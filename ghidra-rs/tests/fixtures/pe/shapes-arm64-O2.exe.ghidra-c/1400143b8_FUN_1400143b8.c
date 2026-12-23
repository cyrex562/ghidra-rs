
ushort FUN_1400143b8(ushort param_1)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  
  uVar1 = param_1 >> 10 & 0x1f;
  if (uVar1 < 0x19) {
    uVar3 = (uint)(short)param_1;
    if (uVar1 < 0xf) {
      if ((int)uVar3 < 0) {
        param_1 = 0x8000;
      }
      else if (uVar3 != 0) {
        param_1 = 0x3c00;
      }
    }
    else {
      uVar2 = -1 << (ulonglong)(9 - (param_1 >> 10) & 0xf);
      if ((uVar3 & (uVar2 ^ 0xffffffff)) != 0) {
        uVar4 = (ushort)uVar2;
        uVar1 = 0;
        if (-1 < (int)uVar3) {
          uVar1 = ~uVar4;
        }
        param_1 = uVar1 + param_1 & uVar4;
      }
    }
  }
  return param_1;
}

