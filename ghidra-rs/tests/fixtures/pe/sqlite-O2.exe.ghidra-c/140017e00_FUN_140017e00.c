
void FUN_140017e00(longlong param_1,int param_2,undefined8 param_3,undefined8 param_4)

{
  if (param_2 < 1) {
    param_3 = 0;
  }
  if (param_2 < 1) {
    param_4 = 0;
    param_2 = 0;
  }
  *(undefined8 *)(param_1 + 0x208) = param_3;
  *(int *)(param_1 + 0x218) = param_2;
  *(undefined8 *)(param_1 + 0x210) = param_4;
  return;
}

