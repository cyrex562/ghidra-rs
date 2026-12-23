
uint FUN_1002b380(uint param_1,uint param_2)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  
  uVar3 = param_1 >> 0x10;
  if ((int)param_2 < 0x10) {
    if (param_2 == 0) {
      return param_1;
    }
    uVar1 = (ushort)((param_1 & 0xffff) >> (param_2 & 0xff)) | (ushort)(uVar3 << (-param_2 & 0xf));
    uVar2 = (uVar3 >> (param_2 & 0xff)) << 0x10;
  }
  else {
    uVar2 = 0;
    uVar1 = (ushort)(uVar3 >> (param_2 & 0xf));
  }
  return uVar1 | uVar2;
}

