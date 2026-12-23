
uint FUN_0042ade8(uint param_1,uint param_2)

{
  short sVar1;
  uint uVar2;
  int iVar3;
  
  sVar1 = (short)(param_1 >> 0x10);
  if ((int)param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar2 = (param_1 & 0xffff) >> (param_2 & 0xff) | (param_1 >> 0x10) << (-param_2 & 0xf);
    iVar3 = (int)sVar1 >> (param_2 & 0xff);
  }
  else {
    uVar2 = (int)sVar1 >> (param_2 & 0xf);
    iVar3 = (int)sVar1 >> 0xf;
  }
  return uVar2 & 0xffff | iVar3 << 0x10;
}

