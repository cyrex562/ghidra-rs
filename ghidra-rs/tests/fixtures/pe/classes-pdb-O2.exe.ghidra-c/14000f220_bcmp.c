
int __cdecl bcmp(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  ulong64 uVar1;
  
  if (param_3 != 0) {
    uVar1 = 0;
    do {
      if (param_1[uVar1] != param_2[uVar1]) {
        return 1;
      }
      uVar1 = uVar1 + 1;
    } while (param_3 != uVar1);
  }
  return 0;
}

