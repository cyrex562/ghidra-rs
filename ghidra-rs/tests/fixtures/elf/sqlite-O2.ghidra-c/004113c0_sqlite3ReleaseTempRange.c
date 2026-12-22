
void sqlite3ReleaseTempRange(long param_1,int param_2,int param_3)

{
  byte bVar1;
  
  if (param_3 == 1) {
    if (param_2 != 0) {
      bVar1 = *(byte *)(param_1 + 0x1f);
      if (bVar1 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar1 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar1 * 4) = param_2;
        return;
      }
    }
  }
  else if (*(int *)(param_1 + 0x28) < param_3) {
    *(int *)(param_1 + 0x28) = param_3;
    *(int *)(param_1 + 0x2c) = param_2;
  }
  return;
}

