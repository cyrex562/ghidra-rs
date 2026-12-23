
int __cdecl __ashrsi3(int param_1,int param_2)

{
  uint uVar1;
  byte bVar2;
  short sVar3;
  uint uVar4;
  
  sVar3 = (short)((uint)param_1 >> 0x10);
  bVar2 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar4 = (int)sVar3 >> (bVar2 & 0x1f);
    uVar1 = (param_1 & 0xffffU) >> (bVar2 & 0x1f) | (int)sVar3 << (-bVar2 & 0xf);
  }
  else {
    uVar1 = (int)sVar3 >> (bVar2 & 0xf);
    uVar4 = (uint)(int)sVar3 >> 0xf;
  }
  return uVar1 & 0xffff | uVar4 << 0x10;
}

