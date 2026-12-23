
int __cdecl __lshrsi3(int param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  
  uVar2 = (uint)param_1 >> 0x10;
  bVar3 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar1 = (param_1 & 0xffffU) >> (bVar3 & 0x1f) | uVar2 << (-bVar3 & 0xf);
    uVar2 = (uVar2 >> (bVar3 & 0x1f)) << 0x10;
  }
  else {
    uVar1 = uVar2 >> (bVar3 & 0xf);
    uVar2 = 0;
  }
  return uVar1 & 0xffff | uVar2;
}

