
void btreeParseCellPtrNoPayload(undefined8 param_1,long param_2,long param_3)

{
  short sVar1;
  
  sVar1 = sqlite3GetVarint(param_2 + 4,param_3);
  *(undefined4 *)(param_3 + 0x10) = 0;
  *(undefined2 *)(param_3 + 0x14) = 0;
  *(ushort *)(param_3 + 0x16) = sVar1 + 4U & 0xff;
  *(undefined8 *)(param_3 + 8) = 0;
  return;
}

