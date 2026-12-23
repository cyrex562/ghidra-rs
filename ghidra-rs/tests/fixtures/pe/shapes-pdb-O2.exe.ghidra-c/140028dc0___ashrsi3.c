
int __cdecl __ashrsi3(int param_1,int param_2)

{
  uint uVar1;
  short sVar2;
  byte bVar3;
  uint uVar4;
  
  sVar2 = (short)((uint)param_1 >> 0x10);
  bVar3 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar4 = (int)sVar2 >> (bVar3 & 0x1f);
    uVar1 = (param_1 & 0xffffU) >> (bVar3 & 0x1f) | (int)sVar2 << (-bVar3 & 0xf);
  }
  else {
    uVar4 = (uint)(int)sVar2 >> 0xf;
    uVar1 = (int)sVar2 >> (bVar3 & 0xf);
  }
  return uVar1 & 0xffff | uVar4 << 0x10;
}

