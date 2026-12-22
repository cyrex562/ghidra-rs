
void sqlite3_str_reset(undefined8 *param_1)

{
  byte bVar1;
  
  bVar1 = *(byte *)((long)param_1 + 0x1d);
  if ((bVar1 & 4) != 0) {
    if (param_1[1] != 0) {
      sqlite3DbFreeNN(*param_1);
      bVar1 = *(byte *)((long)param_1 + 0x1d);
    }
    *(byte *)((long)param_1 + 0x1d) = bVar1 & 0xfb;
  }
  *(undefined4 *)(param_1 + 2) = 0;
  *(undefined4 *)(param_1 + 3) = 0;
  param_1[1] = 0;
  return;
}

