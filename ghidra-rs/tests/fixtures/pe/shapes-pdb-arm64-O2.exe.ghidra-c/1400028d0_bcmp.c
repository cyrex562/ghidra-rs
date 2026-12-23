
int bcmp(uchar *param_1,uchar *param_2,ulong64 param_3)

{
  while( true ) {
    if (param_3 == 0) {
      return 0;
    }
    if (*param_1 != *param_2) break;
    param_3 = param_3 - 1;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  }
  return 1;
}

