
void FUN_10029a4a(undefined4 *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  
  uVar2 = param_5 & 0x7fff;
  if (uVar2 == 0 && (param_3 == 0 && param_4 == 0)) {
    iVar1 = 0;
    uVar3 = 0;
    uVar2 = 0;
  }
  else if (uVar2 == 0x7fff) {
    uVar3 = param_3 >> 0xf | param_4 << 0x11;
    uVar2 = param_4 >> 0xf | 0x7fff0000;
    iVar1 = param_3 << 0x11;
  }
  else {
    uVar3 = param_3 >> 0xf | param_4 << 0x11;
    if ((int)param_4 < 0) {
      iVar1 = param_3 << 0x11;
      uVar2 = uVar2 << 0x10 | (param_4 & 0x7fff8000) >> 0xf;
    }
    else {
      iVar1 = param_3 << 0x11;
      uVar2 = param_4 >> 0xf;
    }
  }
  *param_1 = 0;
  param_1[1] = iVar1;
  param_1[2] = uVar3;
  param_1[3] = uVar2 | (param_5 & 0x8000) << 0x10;
  return;
}

