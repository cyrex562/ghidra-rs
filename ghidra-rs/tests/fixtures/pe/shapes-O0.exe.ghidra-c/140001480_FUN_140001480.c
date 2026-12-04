
int FUN_140001480(uint param_1,uint param_2,uint param_3)

{
  uint uVar1;
  uint uVar2;
  uint local_14;
  undefined8 local_10;
  
  local_10 = DAT_140037090 ^ (longlong)register0x00000020 - 8U;
  FUN_140002e00((undefined1 (*) [16])&local_14,0,4);
  uVar1 = (param_2 & 7) * 2;
  uVar2 = (param_3 & 0xfff) * 0x10;
  local_14 = local_14 & 0xffff0000 | param_1 & 1 | uVar1 | uVar2;
  if (DAT_140037090 != (local_10 ^ (longlong)register0x00000020 - 8U)) {
    FUN_140003ae0();
  }
  return (param_1 & 1) + uVar1 + uVar2;
}

