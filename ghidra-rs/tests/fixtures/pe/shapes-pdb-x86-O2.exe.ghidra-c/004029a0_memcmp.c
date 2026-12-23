
int __cdecl memcmp(uchar *param_1,uchar *param_2,uint param_3)

{
  uint uVar1;
  
  if (param_3 != 0) {
    uVar1 = 0;
    do {
      if ((uint)param_1[uVar1] - (uint)param_2[uVar1] != 0) {
        return (uint)param_1[uVar1] - (uint)param_2[uVar1];
      }
      uVar1 = uVar1 + 1;
    } while (param_3 != uVar1);
  }
  return 0;
}

