
int compare_ci(byte *param_1,byte *param_2)

{
  uint uVar1;
  uint uVar2;
  
  do {
    uVar2 = (uint)*param_1;
    uVar1 = (uint)*param_2;
    if (uVar2 == 0 || uVar1 == 0) break;
    param_2 = param_2 + 1;
    if (uVar1 - 0x41 < 0x1a) {
      uVar1 = uVar1 + 0x20;
    }
    if (uVar2 - 0x41 < 0x1a) {
      uVar2 = uVar2 + 0x20;
    }
    param_1 = param_1 + 1;
  } while (uVar2 == uVar1);
  return uVar2 - uVar1;
}

