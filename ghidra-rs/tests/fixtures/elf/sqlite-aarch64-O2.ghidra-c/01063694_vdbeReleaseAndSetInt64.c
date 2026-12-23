
void vdbeReleaseAndSetInt64(undefined8 *param_1,undefined8 param_2)

{
  if ((*(ushort *)(param_1 + 1) & 0x2400) != 0) {
    vdbeMemClearExternAndSetNull(param_1);
  }
  *param_1 = param_2;
  *(undefined2 *)(param_1 + 1) = 4;
  return;
}

