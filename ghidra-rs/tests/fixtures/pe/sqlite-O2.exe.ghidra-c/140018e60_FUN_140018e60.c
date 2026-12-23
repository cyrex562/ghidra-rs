
undefined8 FUN_140018e60(int param_1,undefined8 param_2,undefined8 param_3,int param_4)

{
  if (param_1 <= param_4) {
    if (DAT_14011ea70 != (code *)0x0) {
      (*DAT_14011ea70)();
    }
    FUN_140018ec0(param_2,param_3,0,0,0);
    if (DAT_14011ea78 != (code *)0x0) {
      (*DAT_14011ea78)();
    }
  }
  return 0;
}

