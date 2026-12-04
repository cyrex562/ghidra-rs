
longlong FUN_140035420(longlong *param_1,int param_2)

{
  longlong lVar1;
  
  lVar1 = *param_1;
  if (param_2 < 0x40) {
    if (param_2 != 0) {
      lVar1 = lVar1 << ((byte)param_2 & 0x3f);
    }
  }
  else {
    lVar1 = 0;
  }
  return lVar1;
}

