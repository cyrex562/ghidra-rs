
void sqlite3ReleaseTempReg_part_0(long param_1,undefined4 param_2)

{
  byte bVar1;
  
  bVar1 = *(byte *)(param_1 + 0x1f);
  if (bVar1 < 8) {
    *(byte *)(param_1 + 0x1f) = bVar1 + 1;
    *(undefined4 *)(param_1 + 200 + (ulong)bVar1 * 4) = param_2;
  }
  return;
}

