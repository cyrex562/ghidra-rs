
void FUN_14000baf0(byte *param_1,undefined2 param_2)

{
  byte *pbVar1;
  
  if ((*param_1 & 1) == 0) {
    pbVar1 = param_1 + 2;
    *param_1 = 2;
  }
  else {
    pbVar1 = *(byte **)(param_1 + 0x10);
    param_1[8] = 1;
    param_1[9] = 0;
    param_1[10] = 0;
    param_1[0xb] = 0;
    param_1[0xc] = 0;
    param_1[0xd] = 0;
    param_1[0xe] = 0;
    param_1[0xf] = 0;
  }
  *(undefined2 *)pbVar1 = param_2;
  pbVar1[2] = 0;
  pbVar1[3] = 0;
  return;
}

