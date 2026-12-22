
void sqlite3PcacheMove(undefined8 *param_1,undefined4 param_2)

{
  (*DAT_004d9250)(*(undefined8 *)(param_1[3] + 0x40),*param_1,*(undefined4 *)(param_1 + 6),param_2);
  *(undefined4 *)(param_1 + 6) = param_2;
  if ((~*(ushort *)((long)param_1 + 0x34) & 10) == 0) {
    pcacheManageDirtyList(param_1,3);
    return;
  }
  return;
}

