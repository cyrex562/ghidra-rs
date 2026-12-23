
double __cdecl trunc(double param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint local_30;
  uint uStack_2c;
  
  uStack_2c = (uint)((ulonglong)param_1 >> 0x20);
  uVar2 = uStack_2c >> 0x14 & 0x7ff;
  if (uVar2 < 0x433) {
    local_30 = SUB84(param_1,0);
    bVar1 = 1;
    if (0x3fe < uVar2) {
      bVar1 = (char)uVar2 + 0xd;
    }
    uVar2 = 0;
    uVar3 = 0xffffffff >> (bVar1 & 0x1f);
    if ((bVar1 & 0x20) == 0) {
      uVar4 = 0xffffffff;
      uVar2 = uVar3;
    }
    else {
      uVar4 = uVar3;
    }
    if ((uVar4 & local_30) != 0 || (uVar2 & uStack_2c) != 0) {
      param_1 = (double)CONCAT44(~uVar2 & uStack_2c,~uVar4 & local_30);
    }
  }
  return param_1;
}

