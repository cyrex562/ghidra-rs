
int __cdecl __ashlsi3(int param_1,int param_2)

{
  uint uVar1;
  byte bVar2;
  uint uVar3;
  
  bVar2 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar3 = param_1 << (bVar2 & 0x1f) & 0xffff;
    uVar1 = (param_1 & 0xffffU) >> (-bVar2 & 0xf) | ((uint)param_1 >> 0x10) << (bVar2 & 0x1f);
  }
  else {
    uVar1 = param_1 << (bVar2 & 0xf);
    uVar3 = 0;
  }
  return uVar1 << 0x10 | uVar3;
}

