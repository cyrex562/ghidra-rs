
int _ValidateImageBase(uchar *param_1)

{
  if ((*(short *)param_1 == 0x5a4d) && (*(int *)(param_1 + *(int *)(param_1 + 0x3c)) == 0x4550)) {
    return (int)((short)*(int *)((longlong)(param_1 + *(int *)(param_1 + 0x3c)) + 0x18) == 0x20b);
  }
  return 0;
}

