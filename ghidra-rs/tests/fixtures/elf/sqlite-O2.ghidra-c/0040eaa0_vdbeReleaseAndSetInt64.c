
void vdbeReleaseAndSetInt64(undefined8 *param_1,undefined8 param_2)

{
  if ((*(byte *)((long)param_1 + 9) & 0x24) == 0) {
    *param_1 = param_2;
    *(undefined2 *)(param_1 + 1) = 4;
    return;
  }
  vdbeMemClearExternAndSetNull();
  *param_1 = param_2;
  *(undefined2 *)(param_1 + 1) = 4;
  return;
}

