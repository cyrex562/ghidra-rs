
int __cdecl _ValidateImageBase(uchar *param_1)

{
  uint uVar1;
  
  uVar1 = 0;
  if ((*(short *)param_1 == 0x5a4d) && (*(int *)(param_1 + *(int *)(param_1 + 0x3c)) == 0x4550)) {
    uVar1 = (uint)(*(short *)(param_1 + (longlong)*(int *)(param_1 + 0x3c) + 0x18) == 0x20b);
  }
  return uVar1;
}

