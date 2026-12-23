
void reg_unpack(undefined1 *param_1,undefined4 param_2)

{
  *param_1 = (char)param_2;
  *(short *)(param_1 + 2) = (short)((uint)param_2 >> 8);
  return;
}

