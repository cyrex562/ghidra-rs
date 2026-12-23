
void FUN_14000ddb0(longlong *param_1,undefined1 param_2)

{
  byte *pbVar1;
  longlong lVar2;
  
  lVar2 = *param_1;
  *(undefined1 *)(lVar2 + 0xb) = param_2;
  pbVar1 = (byte *)(lVar2 + 9);
  *pbVar1 = *pbVar1 | 0x80;
  return;
}

