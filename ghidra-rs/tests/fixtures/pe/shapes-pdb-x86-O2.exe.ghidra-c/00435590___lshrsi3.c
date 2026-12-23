
int __cdecl __lshrsi3(int param_1,int param_2)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = (uint)param_1 >> 0x10;
  bVar1 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar3 = (uVar2 >> (bVar1 & 0x1f)) << 0x10;
    uVar2 = (param_1 & 0xffffU) >> (bVar1 & 0x1f) | uVar2 << (-bVar1 & 0xf);
  }
  else {
    uVar3 = 0;
    uVar2 = uVar2 >> (bVar1 & 0xf);
  }
  return uVar2 & 0xffff | uVar3;
}

