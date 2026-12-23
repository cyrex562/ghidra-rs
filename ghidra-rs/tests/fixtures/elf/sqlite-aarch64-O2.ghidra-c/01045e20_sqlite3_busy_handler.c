
undefined8 sqlite3_busy_handler(long param_1,undefined8 param_2,undefined8 param_3)

{
  *(undefined8 *)(param_1 + 0x278) = param_2;
  *(undefined8 *)(param_1 + 0x280) = param_3;
  *(undefined4 *)(param_1 + 0x288) = 0;
  *(undefined4 *)(param_1 + 0x2dc) = 0;
  return 0;
}

