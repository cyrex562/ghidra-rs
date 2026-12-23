
undefined8 sqlite3GetVarint32(byte *param_1,uint *param_2)

{
  byte bVar1;
  undefined8 uVar2;
  uint uVar3;
  ulong local_8;
  
  bVar1 = param_1[1];
  if (-1 < (char)bVar1) {
    *param_2 = (*param_1 & 0x7f) << 7 | (uint)bVar1;
    return 2;
  }
  if (-1 < (char)param_1[2]) {
    *param_2 = (*param_1 & 0x7f) << 0xe | (bVar1 & 0x7f) << 7 | (int)(char)param_1[2];
    return 3;
  }
  uVar2 = sqlite3GetVarint(param_1,&local_8);
  uVar3 = (uint)local_8;
  if (local_8 >> 0x20 != 0) {
    uVar3 = 0xffffffff;
  }
  *param_2 = uVar3;
  return uVar2;
}

