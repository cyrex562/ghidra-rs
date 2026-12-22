
void sqlite3_result_int64(long *param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)*param_1;
  if ((*(byte *)((long)puVar1 + 9) & 0x24) == 0) {
    *puVar1 = param_2;
    *(undefined2 *)(puVar1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

