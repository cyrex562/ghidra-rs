
void sqlite3_result_int64(long *param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  
  puVar1 = (undefined8 *)*param_1;
  if ((*(ushort *)(puVar1 + 1) & 0x2400) == 0) {
    *puVar1 = param_2;
    *(undefined2 *)(puVar1 + 1) = 4;
    return;
  }
  vdbeReleaseAndSetInt64();
  return;
}

