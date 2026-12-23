
undefined8 sqlite3PutVarint(byte *param_1,ulong param_2)

{
  undefined8 uVar1;
  
  if (param_2 < 0x80) {
    *param_1 = (byte)param_2;
    return 1;
  }
  if (param_2 >> 0xe == 0) {
    param_1[1] = (byte)param_2 & 0x7f;
    *param_1 = (byte)((uint)param_2 >> 7) | 0x80;
    return 2;
  }
  uVar1 = putVarint64();
  return uVar1;
}

