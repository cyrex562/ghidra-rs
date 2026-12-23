
void sqlite3_progress_handler(long param_1,uint param_2,undefined8 param_3,undefined8 param_4)

{
  if ((int)param_2 < 1) {
    param_3 = 0;
  }
  *(undefined8 *)(param_1 + 0x200) = param_3;
  if ((int)param_2 < 1) {
    param_4 = 0;
  }
  *(uint *)(param_1 + 0x210) = param_2 & ((int)param_2 >> 0x1f ^ 0xffffffffU);
  *(undefined8 *)(param_1 + 0x208) = param_4;
  return;
}

