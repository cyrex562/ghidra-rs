
undefined8
sqlite3_autovacuum_pages(long param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  if (*(code **)(param_1 + 0x148) != (code *)0x0) {
    (**(code **)(param_1 + 0x148))(*(undefined8 *)(param_1 + 0x140));
  }
  *(undefined8 *)(param_1 + 0x150) = param_2;
  *(undefined8 *)(param_1 + 0x140) = param_3;
  *(undefined8 *)(param_1 + 0x148) = param_4;
  return 0;
}

